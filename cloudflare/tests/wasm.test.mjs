import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { initSync, handle_mcp_request, server_version } from "../wasm/audible_mcp_wasm.js";

initSync({ module: readFileSync(new URL("../wasm/audible_mcp_wasm_bg.wasm", import.meta.url)) });

test("Worker and WASM versions match", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(server_version(), pkg.version);
});

test("WASM discovery follows lazy mode changes within one isolate", async () => {
  const batch = ["tools/list", "prompts/list", "resources/templates/list"].map(
    (method, id) => ({ jsonrpc: "2.0", id, method, params: {} }),
  );
  for (const lazy of [false, true, false]) {
    const response = await handle_mcp_request(JSON.stringify(batch), undefined, undefined, undefined, lazy);
    const [tools, prompts, templates] = JSON.parse(response);
    assert.equal(tools.result.tools.length, lazy ? 3 : 63);
    assert.ok(!tools.result.tools.some(t => t.name === "download_audiobook"));
    assert.equal(prompts.result.prompts.length, 4);
    assert.equal(templates.result.resourceTemplates.length, 5);
  }
});

test("Amazon login binds the redirect to the selected marketplace", async () => {
  const { begin_login, finish_login } = await import("../wasm/audible_mcp_wasm.js");
  const state = begin_login("uk");
  const session = JSON.parse(state);
  const login = new URL(session.oauth_url);
  assert.equal(login.hostname, "www.amazon.co.uk");
  assert.equal(login.searchParams.get("openid.oa2.code_challenge_method"), "S256");
  assert.ok(!session.oauth_url.includes(session.code_verifier));
  await assert.rejects(finish_login(state, "https://www.amazon.com/ap/maplanding?openid.oa2.authorization_code=test"));
  await assert.rejects(finish_login(state, "https://www.amazon.co.uk/ap/maplanding"));
});

test("US and UK profiles route independently in eager, lazy and batched calls", async t => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const device_private_key = privateKey.export({type:"pkcs1",format:"pem"});
  const worker_profiles = ["us","uk","family-us"].map(name => ({
    name, auth: JSON.stringify({ device_private_key, adp_token:"secret-"+name, locale_code:name==="uk"?"uk":"us" })
  }));
  const hits = [];
  t.mock.method(globalThis, "fetch", async req => {
    hits.push([new URL(req.url).host,req.headers.get("x-adp-token")]);
    const body = req.url.includes("/licenserequest")
      ? {content_license:{status_code:"Granted",license_response:"private-voucher",
          content_metadata:{content_url:{offline_url:"https://cdn.audible.com/book.aaxc"}}}}
      : {items:[{asin:"B001",title:new URL(req.url).host}]};
    return Object.defineProperty(Response.json(body),"url",{value:req.url});
  });
  for (const lazy of [false,true]) {
    const primary_profile = lazy ? "uk" : "us";
    const call = (id,name,args) => ({jsonrpc:"2.0",id,method:"tools/call",params: lazy
      ? {name:"call_tool",arguments:{name,arguments:args}} : {name,arguments:args}});
    const raw = (id,args) => call(id,"audible_api_request",{path:"library",...args});
    const batch = [call(1,"list_profiles",{}),raw(2,{}),raw(3,{profile:"uk"}),raw(4,{profile:"family-us"}),
      raw(5,{profile:"missing"}),raw(6,{path:"checkout"}),raw(7,{method:"POST"}),
      raw(8,{params:{_method:"POST"}}),raw(9,{path:"library?purchase=true"}),raw(10,{path:"%63heckout"}),
      {jsonrpc:"2.0",id:11,method:"resources/read",params:{uri:"audible://profiles"}}];
    const out = JSON.parse(await handle_mcp_request(JSON.stringify(batch),
      JSON.stringify({primary_profile,worker_profiles}),undefined,undefined,lazy));
    assert.equal(out.length,11);
    const info = JSON.parse(out[0].result.content[0].text);
    assert.equal(info.primary_profile,primary_profile);
    assert.deepEqual(info.profiles.map(p=>p.country_code),["us","uk","us"]);
    assert.deepEqual(JSON.parse(out[10].result.contents[0].text),info);
    assert.doesNotMatch(JSON.stringify(out), /secret-|PRIVATE KEY/);
    for(const reply of out.slice(4,10)) assert.equal(reply.error?.code,-32602,JSON.stringify(reply));
    assert.deepEqual(hits.splice(0), [
      [lazy?"api.audible.co.uk":"api.audible.com","secret-"+primary_profile],
      ["api.audible.co.uk","secret-uk"],["api.audible.com","secret-family-us"]
    ]);
    const calls = [
      call(12,"get_library",{profiles:["us","uk"],query:"B001",refresh:true}),
      call(13,"download_book",{profile:"uk",asin:"B001"}),
      call(14,"download_book",{profile:"uk",asin:"B001",output_path:"book.aaxc"}),
      call(15,"edit_books",{profile:"family-us",action:"add_to_wishlist",asins:["B001"]}),
    ];
    const results = JSON.parse(await handle_mcp_request(JSON.stringify(calls),
      JSON.stringify({primary_profile,worker_profiles}),undefined,undefined,lazy));
    const value = i => JSON.parse(results[i].result.content[0].text);
    assert.deepEqual(value(0).libraries.map(p=>[p.profile,p.items[0].title]),
      [["us","api.audible.com"],["uk","api.audible.co.uk"]]);
    assert.equal(value(1).download_url,"https://cdn.audible.com/book.aaxc");
    assert.doesNotMatch(JSON.stringify(results), /private-voucher|secret-/);
    assert.equal(results[2].error.code,-32602);
    assert.equal(value(3).results[0].ok,true);
    assert.deepEqual(hits.splice(0).map(h=>h[1]),["secret-us","secret-uk","secret-uk","secret-family-us"]);
  }
});
