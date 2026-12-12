# Agent Triage Tĩnh Phân Tích Mã Độc (CMP198)

Đồ án môn học **Phân tích mã độc (CMP198)** — Trường Đại học Công nghệ TP.HCM (HUTECH).  
**Hướng đề tài:** Hướng 1 — Agent triage tĩnh (`pefile`, `DIE`, `FLOSS`, `capa`, `YARA`).

## Thành viên nhóm
* **Nguyễn Xuân Trường** — Tooling phân tích tĩnh, lớp chặn Prompt Injection, bộ Benchmark 60 mẫu.
* **Vũ Đăng Khoa** — Lõi AI Agent (ReAct), module sinh & kiểm chứng luật YARA, báo cáo & demo.

## Kiến trúc & Nguyên tắc an toàn
* **VM cô lập:** Toàn bộ quá trình đọc mẫu `.exe` và chạy công cụ phân tích tĩnh diễn ra trong máy ảo cô lập (không Internet).
* **Bảo vệ dữ liệu:** Mô hình SLM (`Ollama`) chỉ nhận dữ liệu đặc trưng dạng JSON đã qua lớp lọc `security/sanitizer.py`, tuyệt đối không gửi file mẫu lên cloud.
* **Vòng lặp ReAct:** Tự động suy luận (`Thought` → `Action` → `Observation`), xuất báo cáo kèm bằng chứng (`evidence`) và tự kiểm chứng luật YARA (`TPR >= 90%`, `FPR = 0`).

## Cấu trúc thư mục chính
* `config/` — Cấu hình đường dẫn công cụ offline (`tools_bin/`) và kết nối Ollama.
* `tools/` — Wrapper gọi `pefile`, `DIE`, `FLOSS`, `capa`, `YARA` chuẩn hóa JSON.
* `security/` — Bộ lọc chống Prompt Injection giấu trong chuỗi file thực thi.
* `agent/` — Vòng lặp ReAct và bộ sinh luật YARA tự động.
* `schemas/` — Hợp đồng dữ liệu Pydantic chung cho toàn hệ thống.
* `eval/` — Script đo các chỉ số F1, tỉ lệ bịa, độ ổn định và kiểm thử an toàn.

## Cài đặt nhanh (trong VM)
```bash
pip install -r requirements.txt
python tools/pe_tool.py <duong_dan_file_exe>
