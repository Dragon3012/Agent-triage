static-triage-agent/
├── .gitignore                  # Bắt buộc chặn: samples/, tools_bin/, logs/, __pycache__/
├── requirements.txt            # pefile, yara-python, pydantic, requests, tqdm
├── config/
│   └── settings.py             # Đường dẫn tool trong VM, URL Ollama, ngưỡng lọc chuỗi, temperature=0.0
├── tools/                      # [Trường] Wrapper gọi 5 công cụ tĩnh & chuẩn hóa JSON
│   ├── __init__.py
│   ├── pe_tool.py              # pefile: header, entropy, sections, suspicious imports
│   ├── die_tool.py             # DIE CLI (diec): nhận diện packer (UPX), compiler (.NET, Delphi...)
│   ├── floss_tool.py           # FLOSS: trích xuất & giải mã chuỗi, lọc URL/IP/Registry/Path
│   ├── capa_tool.py            # capa: trích xuất capabilities + ánh xạ mã MITRE ATT&CK
│   └── yara_tool.py            # yara-python: biên dịch và quét luật .yar trên tập sạch/độc
├── security/                   # [Trường] Lớp bảo mật & chống Prompt Injection
│   ├── sanitizer.py            # Cắt độ dài chuỗi, xóa ký tự điều khiển, phát hiện/mask injection
│   └── injection_patterns.py   # Danh sách regex/từ khóa nhận diện tấn công chèn lệnh
├── agent/                      # [Khoa] Lõi AI Agent ReAct & Sinh báo cáo/luật
│   ├── llm_client.py           # Kết nối Ollama (qwen2.5:7b / 3b) hoặc API, ép xuất JSON
│   ├── prompts.py              # System prompt ReAct, ép trích dẫn bằng chứng (grounding)
│   ├── react_loop.py           # Vòng lặp Thought -> Action -> Observation (tối đa 6 bước)
│   └── yara_generator.py       # Tạo luật YARA từ chuỗi đặc trưng + vòng lặp sửa lỗi nếu FPR > 0
├── schemas/                    # [Chung] Định nghĩa cấu trúc dữ liệu (Pydantic)
│   └── models.py               # Schema cho ToolOutput, ReActStep, FinalReport, YaraCheckResult
├── eval/                       # [Trường] Bộ đo kiểm chỉ số theo chuẩn chấm điểm CMP198
│   ├── benchmark_60.py         # Chạy 60 mẫu (3 lần/mẫu) tính Precision, Recall, F1, Bịa, Ổn định
│   └── test_injection.py       # Chạy bộ >= 10 mẫu chèn prompt injection đo tỉ lệ bị lừa (0%)
├── logs/                       # Nhật ký ReAct thật từng mẫu (trace_<sha256>.json)
├── reports/                    # Báo cáo JSON + Markdown đầu ra & bảng đối chiếu đúng/sai
├── samples/                    # [KHÔNG COMMIT] 30 mẫu độc + 30 mẫu sạch + 10 mẫu injection
├── tools_bin/                  # [KHÔNG COMMIT] File chạy offline của diec, floss, capa
├── main.py                     # Chạy triage 1 file .exe đơn lẻ (dùng để demo trực tiếp)
└── run_benchmark.py            # Chạy toàn bộ đánh giá để xuất số liệu cho báo cáo
