import re
import subprocess
from pathlib import Path
from typing import Tuple


def validate_dump(dump_path: Path, symbol_path: str, timeout: int = 60) -> Tuple[bool, str]:
    cmd = ["dumpchk.exe", "-y", symbol_path, str(dump_path)]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = res.stdout + "\n" + res.stderr
    is_valid = "Finished dump check" in out and "DebugClient cannot open DumpFile" not in out
    return is_valid, out


def run_kd_triage(dump_path: Path, symbol_path: str, timeout: int = 120) -> Tuple[str, str]:
    kd_commands = ".reload; !analyze -v; .bugcheck; vertarget; q"
    cmd = ["kd.exe", "-y", symbol_path, "-z", str(dump_path), "-c", kd_commands]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    lines = (res.stdout + "\n" + res.stderr).splitlines()[:500]
    return "\n".join(lines), " ".join(cmd)


def run_deep_branch(
    dump_path: Path, symbol_path: str, bugcheck_code: str, module_name: str, timeout: int = 120
) -> str:
    code = bugcheck_code.lower()
    if any(x in code for x in ["9f", "133"]):
        cmds = f"!analyze -hang; !kdext*.locks; lmvm {module_name}; q"
    elif any(x in code for x in ["1a", "c2"]):
        cmds = f"!vm; !memusage; !poolused 2; lmvm {module_name}; q"
    elif any(x in code for x in ["124", "ef"]):
        cmds = "!errlog; !process 0 0; q"
    else:
        cmds = f"lmvm {module_name}; knL; .exr -1; q"

    cmd = ["kd.exe", "-y", symbol_path, "-z", str(dump_path), "-c", cmds]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return "\n".join(res.stdout.splitlines()[:400])


def parse_analyze_output(raw: str, file_name: str, case_id: str, kd_cmd: str) -> dict:
    def grab(pattern: str, default: str = "Unknown") -> str:
        m = re.search(pattern, raw, re.MULTILINE | re.IGNORECASE)
        return m.group(1).strip() if m else default

    code = grab(r"BUGCHECK_CODE:\s*([0-9a-fA-Fx]+)", "0x00000000")
    if not code.startswith("0x"):
        code = f"0x{code.zfill(8)}"

    module_name = grab(r"IMAGE_NAME:\s*(\S+)", grab(r"MODULE_NAME:\s*(\S+)", "unknown.sys"))
    bugcheck_name = grab(r"([A-Z0-9_]{5,})\s*\([0-9a-fA-F]+\)", "BUGCHECK_DETECTED")
    wrong_syms = "Wrong symbols" in raw or "symbols could not be loaded" in raw
    is_core = module_name.lower() in {"ntoskrnl.exe", "hal.dll"}

    confidence = "Low" if wrong_syms or is_core else "High"
    symbol_status = "Wrong / Partial Symbols" if wrong_syms else "Symbols OK"

    return {
        "id": case_id,
        "fileName": file_name,
        "dumpType": "Kernel / Minidump (Verified by dumpchk)",
        "bugcheckCode": code,
        "bugcheckName": bugcheck_name,
        "moduleName": module_name,
        "moduleDesc": "請參考 lmvm 輸出確認發行商與版本",
        "moduleVersion": grab(r"DEBUG_FLR_IMAGE_TIMESTAMP:\s*(.+)", "N/A"),
        "confidence": confidence,
        "symbolStatus": symbol_status,
        "osBuild": grab(r"Windows \d+ Kernel Version.+", "Windows Kernel"),
        "bucketId": grab(r"FAILURE_BUCKET_ID:\s*(\S+)", "N/A"),
        "processName": grab(r"PROCESS_NAME:\s*(\S+)", "System"),
        "summary": f"已完成 {file_name} 自動化分析，Bug Check 為 {code} ({bugcheck_name})，嫌疑模組為 {module_name}。",
        "args": [
            {"name": f"Arg{i}", "val": grab(rf"Arg{i}:\s*([0-9a-fA-F`]+)", "N/A"), "desc": "來自 !analyze -v 輸出"}
            for i in range(1, 5)
        ],
        "stack": [{"addr": "STACK", "sym": f"請檢視下方原始日誌或 {module_name} 堆疊", "thirdParty": not is_core}],
        "actions": [
            f"確認 {module_name} 驅動版本是否為最新或存在已知相容性問題。",
            "若為核心模組 ntoskrnl.exe，請沿 STACK_TEXT 往下追蹤第一個出現的第三方驅動程式。",
        ],
        "kdCommand": kd_cmd,
        "rawLog": raw,
    }


def build_markdown_report(data: dict) -> str:
    return (
        f"# BSOD 診斷報告：{data['id']}\n\n"
        f"- **檔案**：`{data['fileName']}`\n"
        f"- **Bug Check**：`{data['bugcheckCode']}` ({data['bugcheckName']})\n"
        f"- **嫌疑模組**：`{data['moduleName']}`\n"
        f"- **歸因信心度**：{data['confidence']} ({data['symbolStatus']})\n\n"
        f"## 診斷摘要\n{data['summary']}\n"
    )
