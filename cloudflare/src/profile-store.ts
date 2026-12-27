import { DurableObject } from "cloudflare:workers";

interface Snapshot {
  revision: number;
  ciphertext: string;
}

// One object per verified identity. Credentials enter storage only after encryption.
export class ProfileStore extends DurableObject {
  async read(): Promise<Snapshot | null> {
    return (await this.ctx.storage.get<Snapshot>("profiles")) ?? null;
  }

  async replace(revision: number, ciphertext: string): Promise<boolean> {
    return this.ctx.storage.transaction(async tx => {
      const current = await tx.get<Snapshot>("profiles");
      if ((current?.revision ?? 0) !== revision) return false;
      await tx.put("profiles", { revision: revision + 1, ciphertext });
      return true;
    });
  }
}
