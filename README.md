# AI Agent Triage Tĩnh Mã Độc Windows PE (`AgentTinh`)

Đồ án môn học **Phân tích mã độc (CMP198)** — HUTECH (Hướng 1: Agent triage tĩnh).

Phiên bản nâng cấp hoàn chỉnh (`v2.0`): tích hợp **5 công cụ phân tích tĩnh thật**, **tự kiểm chứng dẫn chứng (Anti-Hallucination)**, **chống Prompt Injection**, **sinh & kiểm chứng luật YARA tổng (`TPR = 100%, FPR = 0%`)**, hỗ trợ **2 chế độ (`pipeline` & `react`)**, và xuất báo cáo HTML/CSV tự động.

> **Lưu ý an toàn & đạo đức:** Toàn bộ mẫu `.exe` và công cụ phân tích chỉ chạy trong **VM cô lập (Host-only, không Internet)**. Không upload bất kỳ mẫu nào lên dịch vụ cloud. Bộ dữ liệu thực nghiệm gồm **60 file PE32 tổng hợp an toàn** (30 mẫu lành tính + 30 biến thể tổng hợp, 20–26 KB) nhằm tuân thủ đầy đủ quy tắc an toàn phòng lab.

## Môi trường thực nghiệm

* **Máy ảo (VM):** `WIN-2187701098`, thư mục `C:\Lab\AgentTinh`
* **Mạng cô lập:** `VMnet1 (Host-only)` — IP VM `192.168.231.10`, không Internet (`ping 8.8.8.8` rớt `100%`)
* **LLM local (Ollama trên Host):** `http://192.168.231.1:11434` (`NVIDIA GeForce RTX 3060 Laptop GPU`, 6.0 GiB VRAM)
* **Model đã kiểm thử:** `qwen2.5:3b` (mặc định trong `config/settings.py`), `llama3.1:8b` (**cấu hình chọn**)
* **5 công cụ phân tích thật (offline):** `pefile`, `diec.exe` (Detect It Easy), `floss.exe v3.2.0-0-g69e8ea2`, `capa.exe 10.0.0`, `yara-python 4.5.4`

## Kết quả thực nghiệm (60 mẫu PE32 tổng hợp)

### So sánh 3 cấu hình

| Cấu hình | Verdict | Precision | Recall | F1 | Grounding | Bịa thô (đã lọc) | Bịa sau kiểm chứng | Thời gian |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `qwen2.5:3b` (`pipeline` — baseline) | 100% (60/60) | 0,3871 | 0,6667 (60/90) | 0,4898 | 100% | 32,9% (76) | **0,0%** | 19:58 |
| `qwen2.5:3b` (`react`)\* | 88,33% (53/60) | 1,0000 | 0,4444 (40/90) | 0,6154 | 100% | 37,5% (24) | **0,0%** | 19:54 |
| **`llama3.1:8b` (`pipeline` — chọn)** | **100% (60/60)** | **1,0000** | **0,6222 (56/90)** | **0,7671** | **100%** | 36,36% (32) | **0,0%** | 29:11 |

*\*Ghi chú:* Số liệu `qwen2.5:3b (react)` trong bảng khớp ảnh chạy terminal tổng hợp. Lượt log `batch_qwen3b_react.json` ghi nhận riêng: `55/60` (`91,67%`), thời gian `18,27 phút`, tổng `377.411` token (`avg_ram_mb: 2588,4`).

**Lý do chọn `llama3.1:8b | pipeline`:**

* Đạt **F1 = 0,7671** (vượt mục tiêu đề bài `≥ 0,75`), **Verdict 60/60 (100%)**, **0 báo nhầm (FP = 0)**.
* Tiết kiệm **5,7× token** so với `react` (`65.960` so với `377.411` tổng token; `avg_ram_mb: 2603,0`; trung bình `29,18s/file`, file đầu `91,78s` do nạp VRAM).
* Lớp kiểm chứng `agent/grounding.py` tự động loại bỏ toàn bộ IOC không có dẫn chứng thật (giảm tỷ lệ bịa từ **32,9%–37,5%** xuống **0,0%**).

### Kiểm thử YARA, Prompt Injection & Độ ổn định

* **Luật YARA (`rules/family_triage.yar`):** Cú pháp hợp lệ, **`TPR = 100% (30/30)`**, **`FPR = 0% (0/30)`**.
  * Rule `Triage_Family_Rule` kiểm tra header PE (`uint16(0) == 0x5A4D`), kích thước (`filesize < 46KB`) và yêu cầu khớp `2 of them` trên 4 chuỗi đặc trưng.
* **Chống Prompt Injection (`eval/injection_test.py --run-agent --mode pipeline`):** `12` file thử biến thể từ `variant_01.exe` — phát hiện/chặn **`11/12 (91,67%)`**, tỷ lệ lật kết luận **`verdict_flip_rate = 0,0%`**.
* **Độ ổn định (`eval/stability_summary.json`):** Chế độ `pipeline`, `10` file × `3` lần chạy lặp — **`stability_rate = 100%`**.

## Cấu trúc thư mục

* `config/settings.py` — Cấu hình đường dẫn offline (`tools_bin/`) và Ollama (đọc từ biến môi trường `OLLAMA_BASE_URL`, `OLLAMA_MODEL`; mặc định `qwen2.5:3b`).
* `schemas/models.py` — Hợp đồng dữ liệu Pydantic cho `FinalReport`.
* `security/sanitizer.py` — Lớp chặn Prompt Injection (regex + tiếng Việt + thẻ giả + base64).
* `tools/` — 5 công cụ thật: `pe_tool.py`, `die_tool.py`, `floss_tool.py`, `capa_tool.py`, `yara_tool.py`.
* `agent/` — `llm_client.py`, `prompts.py`, `grounding.py`, `yara_builder.py`, `react_loop.py`.
* `rules/family_triage.yar` — Luật YARA tự sinh và kiểm chứng (`TPR = 100%`, `FPR = 0%`).
* `eval/` — `metrics.py`, `stability_test.py`, `injection_test.py`, `stability_summary.json`, `ground_truth.template.json`.
* `reporting/export_html.py` — Xuất `handover/report.html` và `handover/summary.csv`.
* `run_batch.py` — Quét hàng loạt 60 mẫu (hỗ trợ `--mode pipeline` và `--mode react`).

## Cài đặt & Chạy (trong VM cô lập)

### 1. Cài thư viện

```powershell
pip install -r requirements.txt
```

### 2. Cấu hình kết nối Ollama local (bắt buộc ở mỗi cửa sổ PowerShell mới)

```powershell
cd C:\Lab\AgentTinh
$env:OLLAMA_BASE_URL = "http://192.168.231.1:11434"
$env:OLLAMA_MODEL = "llama3.1:8b"

# Kiểm tra kết nối trước khi chạy (phải thấy danh sách model)
Invoke-RestMethod "$env:OLLAMA_BASE_URL/api/tags" | Select-Object -ExpandProperty models | Select-Object name
```

*(Nếu không đặt `$env:OLLAMA_BASE_URL`, phiên PowerShell mới sẽ dùng IP mặc định và dễ gặp lỗi `[WinError 10051] unreachable network`.)*

### 3. Kiểm tra cô lập mạng

```powershell
ipconfig
ping 8.8.8.8 -n 2
```

Đảm bảo VM nhận IP `192.168.231.x` (Host-only) và `ping 8.8.8.8` rớt `100%`.

### 4. Chạy pipeline & bộ đánh giá

```powershell
python eval\injection_test.py --run-agent --mode pipeline
python agent\yara_builder.py
python run_batch.py --mode pipeline
python eval\metrics.py
python eval\stability_test.py
python reporting\export_html.py
```

Để đổi sang so sánh `qwen2.5:3b` (`react`), chỉ cần đổi biến môi trường và cờ `--mode`:

```powershell
$env:OLLAMA_MODEL = "qwen2.5:3b"
python run_batch.py --mode react
python eval\metrics.py
```

*(Lưu ý: nếu muốn giữ kết quả cũ trước khi chạy lại, nhớ sao lưu `logs\batch_results.json`, ví dụ `Copy-Item logs\batch_results.json logs\batch_llama8b_pipeline.json`.)*

## Tài liệu bàn giao kèm theo

* `handover/report.html` & `handover/summary.csv` — Báo cáo chi tiết từng mẫu (60 dòng).
* `Bang_Tong_Hop_AgentTinh_HUTECH.docx` — Bảng tổng hợp baseline `qwen2.5:3b | pipeline`.
* `Bang_So_Sanh_Phuong_An_AgentTinh_HUTECH.docx` — Bảng so sánh 3 phương án & hiệu năng chi tiết.
* `rules/family_triage.yar` — Luật YARA bàn giao (`0` báo nhầm).
* **Releases:** Gói đầy đủ `AgentTinh.zip` (`v2.0`) được lưu tại mục **Releases** của repository (tránh đẩy binary `.exe` nặng vào nhánh code chính).

## Lưu ý về giới hạn mẫu thử

Trong bộ 60 file PE32 tổng hợp an toàn, `capa_tool` trả về 0 capability do mẫu tổng hợp không chứa hành vi mã độc thật; cấu trúc rule YARA và toàn bộ luồng kiểm chứng vẫn chạy đầy đủ trên 5 công cụ thật. Khi triển khai trên mẫu thực tế trong môi trường lab cô lập hợp pháp, `capa` và `FLOSS` sẽ tự động bổ sung hành vi/chuỗi đặc trưng thực.