from fastapi import FastAPI, File, Form, UploadFile, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pathlib import Path
from datetime import datetime
import shutil
import uuid
from kd_analyzer import validate_dump, run_kd_triage, run_deep_branch, parse_analyze_output, build_markdown_report

app = FastAPI(title="LLM_BSOD Analyzer API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = Path("./LLM_BSOD")
RAW_DIR = BASE_DIR / "raw"
CASES_DIR = BASE_DIR / "cases"
WIKI_LOG = BASE_DIR / "wiki" / "log.md"


@app.post("/api/analyze")
async def analyze_dump(
    file: UploadFile = File(...),
    symbol_path: str = Form("srv*C:\\Symbols*https://msdl.microsoft.com/download/symbols"),
    deep_branch: bool = Form(True),
):
    ext = Path(file.filename or "").suffix.lower()
    if ext not in {".dmp", ".mdmp", ".cab"}:
        raise HTTPException(status_code=400, detail="Only .dmp, .mdmp, or .cab files are supported.")

    today = datetime.now().strftime("%Y-%m-%d")
    case_id = f"{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:4]}"
    case_raw_dir = RAW_DIR / f"{today}_{case_id}"
    case_raw_dir.mkdir(parents=True, exist_ok=True)
    CASES_DIR.mkdir(parents=True, exist_ok=True)

    dump_path = case_raw_dir / Path(file.filename).name
    with dump_path.open("wb") as buf:
        shutil.copyfileobj(file.file, buf)

    # Phase 1: Integrity check via dumpchk.exe
    is_valid, chk_log = validate_dump(dump_path, symbol_path)
    if not is_valid:
        raise HTTPException(status_code=422, detail=f"Dump validation failed: {chk_log[-400:]}")

    # Phase 2: Initial triage via kd.exe
    raw_output, kd_cmd = run_kd_triage(dump_path, symbol_path)
    parsed = parse_analyze_output(raw_output, dump_path.name, case_id, kd_cmd)

    # Phase 3: Deep diagnostic branching
    if deep_branch and parsed["bugcheckCode"] != "0x00000000":
        extra_output = run_deep_branch(
            dump_path, symbol_path, parsed["bugcheckCode"], parsed["moduleName"]
        )
        if extra_output:
            parsed["rawLog"] += f"\n\n--- Phase 2 Deep Branch ---\n{extra_output}"

    # Phase 5: Write case report & append wiki/log.md
    report_path = CASES_DIR / f"{case_id}-report.md"
    report_path.write_text(build_markdown_report(parsed), encoding="utf-8")

    if WIKI_LOG.parent.exists():
        entry = (
            f"\n## [{today}] diagnose | {case_id} ({parsed['bugcheckName']} / {parsed['moduleName']})\n"
            f"- **檔案**：`{dump_path.name}`\n"
            f"- **報告**：`cases/{case_id}-report.md`\n"
        )
        with WIKI_LOG.open("a", encoding="utf-8") as f:
            f.write(entry)

    return parsed


@app.get("/api/cases")
def list_cases():
    if not CASES_DIR.exists():
        return {"cases": []}
    files = sorted(CASES_DIR.glob("*-report.md"), reverse=True)
    return {"cases": [f.name for f in files]}
