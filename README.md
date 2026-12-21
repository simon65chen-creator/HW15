# LLM_BSOD Web Analyzer（前後端完整專案包）

## 環境需求
1. Windows 10 / 11 / Windows Server（用於執行微軟除錯工具）
2. 安裝 **Windows SDK - Debugging Tools for Windows**（確保 `dumpchk.exe` 與 `kd.exe` 已加入系統 `PATH`）
3. Python 3.11+

## 快速啟動後端
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```

## 前端連接方式
直接開啟 `bsod_analyzer.html`，在右側「自訂後端 API 端點」填入您的 HTTPS 服務位址（本機開發可搭配反向代理提供 HTTPS），即可上傳 `.dmp` / `.mdmp` / `.cab` 並自動歸檔至 `LLM_BSOD/raw/`、`cases/` 與 `wiki/log.md`。
