use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::client::ms_to_hms;
use crate::error::{AudibleError, Result};

/// Snapshot of the local DRM-free audio player state.
#[derive(Debug, Clone, Serialize)]
pub struct PlayerStatus {
    pub state: String,
    pub file_path: Option<String>,
    pub asin: Option<String>,
    pub position_ms: i64,
    pub position_hms: Option<String>,
    pub duration_ms: Option<i64>,
    pub duration_hms: Option<String>,
    pub speed: f32,
    pub volume: f32,
}

impl Default for PlayerStatus {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            file_path: None,
            asin: None,
            position_ms: 0,
            position_hms: ms_to_hms(Some(0)),
            duration_ms: None,
            duration_hms: None,
            speed: 1.0,
            volume: 1.0,
        }
    }
}

/// Validate that `path` exists and is a supported local DRM-free audio file.
pub fn validate_drm_free_audio_path(path: &Path) -> Result<PathBuf> {
    crate::client::validate_no_traversal(path)?;
    if !path.exists() {
        return Err(AudibleError::InvalidInput(format!(
            "Audio file not found: {}",
            path.display()
        )));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(ext.as_str(), "aax" | "aaxc") {
        return Err(AudibleError::InvalidInput(format!(
            "DRM-protected Audible files (.{ext}) are not supported by the local audio player. \
             Only standard DRM-free audio files (.mp3, .m4a, .m4b, .flac, .wav, .ogg) are supported."
        )));
    }
    if !matches!(ext.as_str(), "mp3" | "m4a" | "m4b" | "flac" | "wav" | "ogg") {
        return Err(AudibleError::InvalidInput(format!(
            "Unsupported audio extension '.{ext}'. Supported DRM-free formats: mp3, m4a, m4b, flac, wav, ogg"
        )));
    }
    Ok(path.to_path_buf())
}

#[cfg(feature = "audio-player")]
mod backend {
    use super::*;
    use rodio::{Decoder, DeviceSinkBuilder, Player, Source};
    use std::fs::File;
    use std::sync::mpsc::{self, Sender, SyncSender};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    enum PlayerCommand {
        Play {
            path: PathBuf,
            asin: Option<String>,
            start_ms: Option<i64>,
            speed: Option<f32>,
            volume: Option<f32>,
            reply: SyncSender<Result<PlayerStatus>>,
        },
        Pause {
            reply: SyncSender<Result<PlayerStatus>>,
        },
        Resume {
            reply: SyncSender<Result<PlayerStatus>>,
        },
        Stop {
            reply: SyncSender<Result<PlayerStatus>>,
        },
        Seek {
            position_ms: i64,
            reply: SyncSender<Result<PlayerStatus>>,
        },
        SetSpeed {
            speed: f32,
            reply: SyncSender<Result<PlayerStatus>>,
        },
        SetVolume {
            volume: f32,
            reply: SyncSender<Result<PlayerStatus>>,
        },
        Status {
            reply: SyncSender<Result<PlayerStatus>>,
        },
    }

    struct ActiveTrack {
        file_path: PathBuf,
        asin: Option<String>,
        duration_ms: Option<i64>,
        player: Player,
    }

    #[derive(Clone, Default)]
    pub struct AudioPlayerHandle {
        tx: Arc<Mutex<Option<Sender<PlayerCommand>>>>,
    }

    impl AudioPlayerHandle {
        pub fn new() -> Self {
            Self::default()
        }

        fn ensure_thread(&self) -> Result<Sender<PlayerCommand>> {
            let mut guard = self
                .tx
                .lock()
                .map_err(|_| AudibleError::InvalidInput("Audio player lock poisoned".into()))?;
            if let Some(ref tx) = *guard {
                return Ok(tx.clone());
            }

            let (tx, rx) = mpsc::channel::<PlayerCommand>();
            std::thread::Builder::new()
                .name("audible-mcp-audio".to_string())
                .spawn(move || {
                    let mut device_sink = None;
                    let mut active: Option<ActiveTrack> = None;

                    let build_status = |active: &Option<ActiveTrack>| -> PlayerStatus {
                        match active {
                            None => PlayerStatus::default(),
                            Some(track) => {
                                let pos_ms = track.player.get_pos().as_millis() as i64;
                                let state = if track.player.empty() {
                                    "stopped"
                                } else if track.player.is_paused() {
                                    "paused"
                                } else {
                                    "playing"
                                };
                                PlayerStatus {
                                    state: state.to_string(),
                                    file_path: Some(track.file_path.to_string_lossy().into_owned()),
                                    asin: track.asin.clone(),
                                    position_ms: pos_ms,
                                    position_hms: ms_to_hms(Some(pos_ms)),
                                    duration_ms: track.duration_ms,
                                    duration_hms: ms_to_hms(track.duration_ms),
                                    speed: track.player.speed(),
                                    volume: track.player.volume(),
                                }
                            }
                        }
                    };

                    while let Ok(cmd) = rx.recv() {
                        match cmd {
                            PlayerCommand::Play {
                                path,
                                asin,
                                start_ms,
                                speed,
                                volume,
                                reply,
                            } => {
                                let res = (|| -> Result<PlayerStatus> {
                                    if let Some(ms) = start_ms
                                        && ms < 0
                                    {
                                        return Err(AudibleError::InvalidInput(
                                            "start_ms cannot be negative".into(),
                                        ));
                                    }
                                    if let Some(spd) = speed
                                        && !(0.25..=4.0).contains(&spd)
                                    {
                                        return Err(AudibleError::InvalidInput(
                                            "speed must be between 0.25 and 4.0".into(),
                                        ));
                                    }
                                    if let Some(vol) = volume
                                        && !(0.0..=2.0).contains(&vol)
                                    {
                                        return Err(AudibleError::InvalidInput(
                                            "volume must be between 0.0 and 2.0".into(),
                                        ));
                                    }
                                    let valid_path = validate_drm_free_audio_path(&path)?;
                                    if device_sink.is_none() {
                                        let sink =
                                            DeviceSinkBuilder::open_default_sink().map_err(|e| {
                                                AudibleError::InvalidInput(format!(
                                                    "Failed to open default audio output device: {e}"
                                                ))
                                            })?;
                                        device_sink = Some(sink);
                                    }
                                    let file = File::open(&valid_path)?;
                                    let decoder = Decoder::try_from(file).map_err(|e| {
                                        AudibleError::InvalidInput(format!(
                                            "Failed to decode audio file '{}': {e}",
                                            valid_path.display()
                                        ))
                                    })?;
                                    let duration_ms =
                                        decoder.total_duration().map(|d| d.as_millis() as i64);

                                    if let Some(prev) = active.take() {
                                        prev.player.stop();
                                    }

                                    let sink = device_sink.as_ref().expect("device sink open");
                                    let player = Player::connect_new(sink.mixer());
                                    if let Some(spd) = speed {
                                        player.set_speed(spd);
                                    }
                                    if let Some(vol) = volume {
                                        player.set_volume(vol);
                                    }
                                    player.append(decoder);
                                    if let Some(ms) = start_ms
                                        && ms > 0
                                    {
                                        let _ = player.try_seek(Duration::from_millis(ms as u64));
                                    }
                                    player.play();

                                    active = Some(ActiveTrack {
                                        file_path: valid_path,
                                        asin,
                                        duration_ms,
                                        player,
                                    });
                                    Ok(build_status(&active))
                                })();
                                let _ = reply.send(res);
                            }
                            PlayerCommand::Pause { reply } => {
                                if let Some(ref track) = active {
                                    track.player.pause();
                                }
                                let _ = reply.send(Ok(build_status(&active)));
                            }
                            PlayerCommand::Resume { reply } => {
                                if let Some(ref track) = active {
                                    track.player.play();
                                }
                                let _ = reply.send(Ok(build_status(&active)));
                            }
                            PlayerCommand::Stop { reply } => {
                                let status_before = build_status(&active);
                                if let Some(track) = active.take() {
                                    track.player.stop();
                                }
                                let mut stopped = status_before;
                                stopped.state = "stopped".to_string();
                                let _ = reply.send(Ok(stopped));
                            }
                            PlayerCommand::Seek { position_ms, reply } => {
                                let res = match active {
                                    None => Err(AudibleError::InvalidInput(
                                        "No audio track is currently loaded".into(),
                                    )),
                                    Some(ref track) => {
                                        if position_ms < 0 {
                                            Err(AudibleError::InvalidInput(
                                                "position_ms cannot be negative".into(),
                                            ))
                                        } else {
                                            track
                                                .player
                                                .try_seek(Duration::from_millis(position_ms as u64))
                                                .map(|()| build_status(&active))
                                                .map_err(|e| {
                                                    AudibleError::InvalidInput(format!(
                                                        "Seek failed: {e:?}"
                                                    ))
                                                })
                                        }
                                    }
                                };
                                let _ = reply.send(res);
                            }
                            PlayerCommand::SetSpeed { speed, reply } => {
                                let res = if !(0.25..=4.0).contains(&speed) {
                                    Err(AudibleError::InvalidInput(
                                        "speed must be between 0.25 and 4.0".into(),
                                    ))
                                } else {
                                    if let Some(ref track) = active {
                                        track.player.set_speed(speed);
                                    }
                                    Ok(build_status(&active))
                                };
                                let _ = reply.send(res);
                            }
                            PlayerCommand::SetVolume { volume, reply } => {
                                let res = if !(0.0..=2.0).contains(&volume) {
                                    Err(AudibleError::InvalidInput(
                                        "volume must be between 0.0 and 2.0".into(),
                                    ))
                                } else {
                                    if let Some(ref track) = active {
                                        track.player.set_volume(volume);
                                    }
                                    Ok(build_status(&active))
                                };
                                let _ = reply.send(res);
                            }
                            PlayerCommand::Status { reply } => {
                                let _ = reply.send(Ok(build_status(&active)));
                            }
                        }
                    }
                })
                .map_err(|e| {
                    AudibleError::InvalidInput(format!("Failed to spawn audio player thread: {e}"))
                })?;

            *guard = Some(tx.clone());
            Ok(tx)
        }

        pub fn play(
            &self,
            path: PathBuf,
            asin: Option<String>,
            start_ms: Option<i64>,
            speed: Option<f32>,
            volume: Option<f32>,
        ) -> Result<PlayerStatus> {
            if let Some(ms) = start_ms
                && ms < 0
            {
                return Err(AudibleError::InvalidInput(
                    "start_ms cannot be negative".into(),
                ));
            }
            if let Some(spd) = speed
                && !(0.25..=4.0).contains(&spd)
            {
                return Err(AudibleError::InvalidInput(
                    "speed must be between 0.25 and 4.0".into(),
                ));
            }
            if let Some(vol) = volume
                && !(0.0..=2.0).contains(&vol)
            {
                return Err(AudibleError::InvalidInput(
                    "volume must be between 0.0 and 2.0".into(),
                ));
            }
            let valid_path = validate_drm_free_audio_path(&path)?;
            let tx = self.ensure_thread()?;
            let (reply, rx) = mpsc::sync_channel(1);
            tx.send(PlayerCommand::Play {
                path: valid_path,
                asin,
                start_ms,
                speed,
                volume,
                reply,
            })
            .map_err(|_| AudibleError::InvalidInput("Audio player thread exited".into()))?;
            rx.recv().map_err(|_| {
                AudibleError::InvalidInput("Audio player thread dropped reply".into())
            })?
        }

        pub fn pause(&self) -> Result<PlayerStatus> {
            let tx = self.ensure_thread()?;
            let (reply, rx) = mpsc::sync_channel(1);
            tx.send(PlayerCommand::Pause { reply })
                .map_err(|_| AudibleError::InvalidInput("Audio player thread exited".into()))?;
            rx.recv().map_err(|_| {
                AudibleError::InvalidInput("Audio player thread dropped reply".into())
            })?
        }

        pub fn resume(&self) -> Result<PlayerStatus> {
            let tx = self.ensure_thread()?;
            let (reply, rx) = mpsc::sync_channel(1);
            tx.send(PlayerCommand::Resume { reply })
                .map_err(|_| AudibleError::InvalidInput("Audio player thread exited".into()))?;
            rx.recv().map_err(|_| {
                AudibleError::InvalidInput("Audio player thread dropped reply".into())
            })?
        }

        pub fn stop(&self) -> Result<PlayerStatus> {
            let tx = self.ensure_thread()?;
            let (reply, rx) = mpsc::sync_channel(1);
            tx.send(PlayerCommand::Stop { reply })
                .map_err(|_| AudibleError::InvalidInput("Audio player thread exited".into()))?;
            rx.recv().map_err(|_| {
                AudibleError::InvalidInput("Audio player thread dropped reply".into())
            })?
        }

        pub fn seek(&self, position_ms: i64) -> Result<PlayerStatus> {
            if position_ms < 0 {
                return Err(AudibleError::InvalidInput(
                    "position_ms cannot be negative".into(),
                ));
            }
            let tx = self.ensure_thread()?;
            let (reply, rx) = mpsc::sync_channel(1);
            tx.send(PlayerCommand::Seek { position_ms, reply })
                .map_err(|_| AudibleError::InvalidInput("Audio player thread exited".into()))?;
            rx.recv().map_err(|_| {
                AudibleError::InvalidInput("Audio player thread dropped reply".into())
            })?
        }

        pub fn set_speed(&self, speed: f32) -> Result<PlayerStatus> {
            if !(0.25..=4.0).contains(&speed) {
                return Err(AudibleError::InvalidInput(
                    "speed must be between 0.25 and 4.0".into(),
                ));
            }
            let tx = self.ensure_thread()?;
            let (reply, rx) = mpsc::sync_channel(1);
            tx.send(PlayerCommand::SetSpeed { speed, reply })
                .map_err(|_| AudibleError::InvalidInput("Audio player thread exited".into()))?;
            rx.recv().map_err(|_| {
                AudibleError::InvalidInput("Audio player thread dropped reply".into())
            })?
        }

        pub fn set_volume(&self, volume: f32) -> Result<PlayerStatus> {
            if !(0.0..=2.0).contains(&volume) {
                return Err(AudibleError::InvalidInput(
                    "volume must be between 0.0 and 2.0".into(),
                ));
            }
            let tx = self.ensure_thread()?;
            let (reply, rx) = mpsc::sync_channel(1);
            tx.send(PlayerCommand::SetVolume { volume, reply })
                .map_err(|_| AudibleError::InvalidInput("Audio player thread exited".into()))?;
            rx.recv().map_err(|_| {
                AudibleError::InvalidInput("Audio player thread dropped reply".into())
            })?
        }

        pub fn status(&self) -> Result<PlayerStatus> {
            let guard = self
                .tx
                .lock()
                .map_err(|_| AudibleError::InvalidInput("Audio player lock poisoned".into()))?;
            let Some(ref tx) = *guard else {
                return Ok(PlayerStatus::default());
            };
            let (reply, rx) = mpsc::sync_channel(1);
            tx.send(PlayerCommand::Status { reply })
                .map_err(|_| AudibleError::InvalidInput("Audio player thread exited".into()))?;
            rx.recv().map_err(|_| {
                AudibleError::InvalidInput("Audio player thread dropped reply".into())
            })?
        }
    }
}

#[cfg(not(feature = "audio-player"))]
mod backend {
    use super::*;

    #[derive(Clone, Default)]
    pub struct AudioPlayerHandle;

    impl AudioPlayerHandle {
        pub fn new() -> Self {
            Self
        }

        fn disabled_err(&self) -> AudibleError {
            AudibleError::InvalidInput(
                "Local audio playback is disabled in this build. Rebuild with `--features audio-player`."
                    .into(),
            )
        }

        pub fn play(
            &self,
            _path: PathBuf,
            _asin: Option<String>,
            _start_ms: Option<i64>,
            _speed: Option<f32>,
            _volume: Option<f32>,
        ) -> Result<PlayerStatus> {
            Err(self.disabled_err())
        }

        pub fn pause(&self) -> Result<PlayerStatus> {
            Err(self.disabled_err())
        }

        pub fn resume(&self) -> Result<PlayerStatus> {
            Err(self.disabled_err())
        }

        pub fn stop(&self) -> Result<PlayerStatus> {
            Err(self.disabled_err())
        }

        pub fn seek(&self, _position_ms: i64) -> Result<PlayerStatus> {
            Err(self.disabled_err())
        }

        pub fn set_speed(&self, _speed: f32) -> Result<PlayerStatus> {
            Err(self.disabled_err())
        }

        pub fn set_volume(&self, _volume: f32) -> Result<PlayerStatus> {
            Err(self.disabled_err())
        }

        pub fn status(&self) -> Result<PlayerStatus> {
            Ok(PlayerStatus::default())
        }
    }
}

pub use backend::AudioPlayerHandle;
