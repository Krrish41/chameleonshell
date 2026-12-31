/**
 * Compiles the Python files of the published site once, so that no visitor's browser has to do it at every start.
 *
 *     node scripts/compile_engine.mjs <folder with the Pyodide files and engine.pack>
 *
 * build_pages.py runs this. Pyodide itself compiles, because bytecode fits only the Python that made it.
 * It also leaves out parts of the standard library that the engine does not use.
 */
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const folder = path.resolve(process.argv[2]);
const file = (name) => path.join(folder, name);

const PACK = `
import importlib._bootstrap_external as external, importlib.util, io, zipfile

UNUSED = {"_pyrepl", "doctest", "imaplib", "mailbox", "multiprocessing", "optparse", "pdb", "pickletools", "poplib",
          "pydoc", "smtplib", "unittest", "wsgiref", "xml", "xmlrpc"}

def pack(data, library):
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as old, zipfile.ZipFile(out, "w") as new:
        for item in old.infolist():
            name, content = item.filename, old.read(item)
            top = name.split("/")[0].removesuffix(".py")
            if library and top in UNUSED:
                continue
            if name.endswith(".py"):
                # 2 leaves out the help texts. Pyodide reads its own while it runs.
                level = 2 if library and top not in ("pyodide", "_pyodide") else 0
                code = compile(content, name, "exec", dont_inherit=True, optimize=level)
                content, name = bytes(external._code_to_hash_pyc(code, importlib.util.source_hash(content), False)), name + "c"
            new.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), content, zipfile.ZIP_DEFLATED, 9)
    return out.getvalue()
`;

const { loadPyodide } = await import(pathToFileURL(file("pyodide.mjs")).href);
const python = await loadPyodide({ indexURL: folder, stdLibURL: file("python_stdlib.pack") });
python.runPython(PACK);
const pack = python.globals.get("pack");
for (const [name, library] of [["python_stdlib.pack", true], ["engine.pack", false]]) {
  const before = readFileSync(file(name));
  const after = pack(python.toPy(new Uint8Array(before)), library).toJs();
  writeFileSync(file(name), after);
  console.log(`[OK]   ${name}: compiled, ${Math.round(before.length / 1000)} KB before, ${Math.round(after.length / 1000)} KB now`);
}
