// Re-read CodeQL's original SARIF separately, before the ephemeral runner disappears.
// No source snippets, diagnostics, machine paths or arbitrary text leave this process.
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");

function check(ok) {
    if (!ok) throw Error("SARIF reconciliation failed");
}
function hash(bytes) {
    return crypto.createHash("sha256").update(bytes).digest("hex");
}
function fileLocation(run, loc, rev) {
    const { artifactLocation: ref, region } = loc.physicalLocation;
    const uri = ref.uri ?? run.artifacts[ref.index].location.uri;
    const target = new URL(uri, "file://" + process.cwd() + "/");
    check(target.protocol === "file:" && !target.host && !target.search && !target.hash);
    const file = path.relative(process.cwd(), decodeURIComponent(target.pathname));
    check(/^[A-Za-z0-9._/-]+$/.test(file) && !file.split("/").includes(".."));
    const bytes = execFileSync("git", ["show", rev + ":" + file], {stdio:["ignore","pipe","ignore"]});
    check(hash(bytes) === hash(fs.readFileSync(file)));
    check(Number.isSafeInteger(region.startLine) && region.startLine > 0);
    return [file,region.startLine,hash(bytes)];
}
function main() {
    const [input, output] = process.argv.slice(2);
    const dest = path.dirname(output);
    const code = JSON.parse(fs.readFileSync(output)).code;
    const {runs} = JSON.parse(fs.readFileSync(path.join(dest,"review.sarif")));
    const rev = execFileSync("git",["rev-parse","HEAD"],{encoding:"utf8"}).trim();
    check(rev === process.env.EXPECTED_SHA);
    const names = fs.readdirSync(input).filter(n=>n.endsWith(".sarif")).sort();
    check(JSON.stringify(names) === JSON.stringify(Object.keys(code).sort().map(k=>k+".sarif")));
    check(names.length === runs.length && names.length > 0);
    const counts = {};
    for (const name of names) {
        const lang = name.slice(0,-6);
        const bytes = fs.readFileSync(path.join(input,name));
        const source = JSON.parse(bytes);
        check(source.runs.length === 1);
        const run = source.runs[0];
        const safe = runs.find(row=>row.properties.language === lang);
        check(hash(bytes) === safe.properties.inputSarifSha256 && hash(bytes) === code[lang].sha256);
        check(safe.versionControlProvenance[0].revisionId === rev);
        const all = [run.tool.driver,...(run.tool.extensions ?? [])].flatMap(t=>t.rules ?? []);
        const defs = new Map(all.map(r=>[r.id,r]));
        check(all.length === defs.size && defs.size === code[lang].rules);
        const original = run.results.map(hit=>{
            const props = defs.get(hit.ruleId).properties ?? {};
            const score = Number(props["security-severity"] ?? 0);
            check(Number.isFinite(score) && score >= 0 && score < 7);
            return [hit.ruleId,score,hit.locations.map(loc=>fileLocation(run,loc,rev))];
        });
        const projected = safe.results.map(hit=>[hit.ruleId,Number(hit.properties["security-severity"]),
            hit.locations.map(loc=>[loc.physicalLocation.artifactLocation.uri,
                                    loc.physicalLocation.region.startLine,loc.properties.fileSha256])]);
        const normalize = rows => rows.map(row=>JSON.stringify(row)).sort();
        check(original.length === code[lang].findings);
        check(JSON.stringify(normalize(original)) === JSON.stringify(normalize(projected)));
        const entries = normalize(original).map(hash);
        counts[lang] = {source:hash(bytes),rules:defs.size,total:run.results.length,
                        locations:original.reduce((n,r)=>n+r[2].length,0),entries};
    }
    fs.writeFileSync(path.join(dest,"reconciliation.json"),JSON.stringify({revision:rev,counts}));
}
try { main(); } catch { console.error("SARIF coverage mismatch"); process.exitCode = 1; }
