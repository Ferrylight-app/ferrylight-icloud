// Two independent loopback origins. Only the explicitly allowed endpoint grants access.
const {chromium} = require("playwright-core");
const {createServer} = require("node:http");
const assert = require("node:assert/strict");
const {execFileSync} = require("node:child_process");
const fixture = require("../fixtures/pages.json")[1];
const page = execFileSync(process.argv[2], {input:JSON.stringify(fixture.input)});
assert.deepEqual(JSON.parse(page), fixture.expected);

async function serve(handler) {
    const server = createServer(handler);
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    return {server, origin:"http://127.0.0.1:" + server.address().port};
}

(async () => {
    const host = await serve((req, res) => {
        res.setHeader("Content-Type","text/html");
        res.end("<title>Fixture</title>");
    });
    let requests = 0;
    const api = await serve((req, res) => {
        assert.equal(req.headers.origin, host.origin);
        assert.equal(req.headers.cookie, undefined);
        requests++;
        if (req.url === "/allow") res.setHeader("Access-Control-Allow-Origin",host.origin);
        res.setHeader("Content-Type","application/json");
        res.end(page);
    });
    let browser;
    try {
        browser = await chromium.launch({executablePath:process.env.CHROME});
        const context = await browser.newContext();
        const tab = await context.newPage();
        await tab.goto(host.origin);
        const first = await tab.evaluate(async base => {
            const cache = await caches.open("synthetic");
            await cache.add(base+"/allow");
            const refused = await fetch(base+"/deny").then(()=>false, e=>e.name==="TypeError");
            return [refused, (await cache.keys()).length];
        }, api.origin);
        assert.deepEqual(first,[true,1]);
        await tab.close();
        const reopened = await context.newPage();
        await reopened.goto(host.origin);
        await context.setOffline(true);
        const second = await reopened.evaluate(async base => {
            const cached = await caches.match(base+"/allow");
            const offline = await fetch(base+"/offline").then(()=>false,e=>e.name==="TypeError");
            await caches.delete("synthetic");
            return [offline, await cached.json(), !!(await caches.match(base+"/allow"))];
        }, api.origin);
        assert.deepEqual(second,[true,fixture.expected,false]);
        assert.equal(requests,2);
        console.log("PASS Chromium offline restart and CORS");
    } finally {
        if (browser) await browser.close();
        host.server.close();
        api.server.close();
    }
})().catch(err=>{console.error(err); process.exitCode=1;});
