# Hệ thống Thu thập và Phân tích IoC (Indicators of Compromise)

Hệ thống tự động thu thập IoC từ các nguồn công khai, phân tích, tổng hợp và tích hợp vào MISP.

## 📋 Mô tả

Dự án này là một hệ thống tự động hóa để:
- Thu thập IoC từ nhiều nguồn công khai (AbuseIPDB, AlienVault OTX, URLHaus, MalwareBazaar)
- Xử lý và chuẩn hóa dữ liệu IoC
- Làm giàu dữ liệu từ các dịch vụ threat intelligence
- Tích hợp vào MISP (Malware Information Sharing Platform)

## 🚀 Cài đặt

### 1. Cài đặt dependencies

```bash
pip install -r requirements.txt
```

### 2. Cấu hình môi trường

Tạo file `.env` từ `.env.example`:

```bash
cp .env.example .env
```

Cập nhật các thông tin trong file `.env`:
- API keys cho các nguồn thu thập
- Thông tin kết nối database (PostgreSQL)
- Thông tin kết nối MISP

### 3. Cấu hình database

Tạo database PostgreSQL:

```bash
createdb ioc_db
```

Chạy schema SQL:

```bash
psql -d ioc_db -f src/storage/schema.sql
```

Hoặc import trực tiếp trong psql:

```sql
\i src/storage/schema.sql
```

### 4. Cấu hình collectors

Chỉnh sửa file `configs/collectors.yaml` để bật/tắt các nguồn thu thập và cấu hình rate limiting.

## 📖 Sử dụng

### Chạy thu thập một lần

```bash
python run.py
```

Script này sẽ:
1. Thu thập IoC từ tất cả các nguồn đã cấu hình
2. Xử lý và chuẩn hóa dữ liệu
3. Lưu vào database
4. Tích hợp vào MISP

### Chạy theo lịch định kỳ

Để chạy theo lịch, bạn có thể sử dụng:
- **Cron** (Linux/Mac): Thêm vào crontab
  ```bash
  0 */6 * * * cd /path/to/IoC && python run.py
  ```
- **Task Scheduler** (Windows): Tạo scheduled task
- **Systemd timer** (Linux): Tạo systemd service và timer

## 📁 Cấu trúc thư mục

```
IoC/
├── configs/              # Cấu hình hệ thống
│   ├── collectors.yaml   # Cấu hình collectors
│   ├── labeling_rules.yaml  # Quy tắc gắn nhãn
│   ├── settings.py       # Settings Python
│   └── whitelist.yaml    # Whitelist
│
├── data/
│   └── raw/              # Dữ liệu thô thu thập
│
├── scripts/              # Utility scripts
│   └── process_from_raw.py  # Process IOCs from raw data files
│
├── src/                  # Source code
│   ├── collectors/       # Các nguồn thu thập
│   │   ├── abuseipdb.py
│   │   ├── alienvault_otx.py
│   │   └── malwareBazaar.py
│   │
│   ├── processors/       # Xử lý dữ liệu
│   │   ├── normalize.py
│   │   ├── validate.py
│   │   ├── deduplicate.py
│   │   └── enrich.py
│   │
│   ├── labeling/         # Gắn nhãn
│   │   └── threat_labeler.py
│   │
│   ├── storage/          # Lưu trữ
│   │   ├── postgres.py
│   │   └── misp.py
│   │
│   ├── models/           # Data models
│   │   └── ioc.py
│   │
│   ├── orchestrator/     # Điều phối
│   │   ├── engine.py
│   │   └── state_manager.py
│   │
│   └── utils/            # Utilities
│       └── logger.py
│
└── README.md
```

## 🔧 Cấu hình

### API Keys

Các API keys cần thiết (tùy chọn tùy vào nguồn sử dụng):
- **AbuseIPDB**: Cần đăng ký tại https://www.abuseipdb.com/
- **VirusTotal**: Cần đăng ký tại https://www.virustotal.com/
- **AlienVault OTX**: Cần đăng ký tại https://otx.alienvault.com/

Một số nguồn không cần API key:
- URLHaus
- MalwareBazaar

### Database

Hệ thống sử dụng PostgreSQL để lưu trữ IoC. Đảm bảo PostgreSQL đã được cài đặt và chạy.

### MISP

Cấu hình URL và API key của MISP instance trong file `.env`.

## 📝 Ghi chú

- Hệ thống tự động xử lý rate limiting để tránh bị block API
- Dữ liệu được lưu cả vào database và MISP
- Hệ thống chỉ thu thập IoC mới, tránh trùng lặp dữ liệu cũ

## 🔍 Troubleshooting

### Lỗi kết nối database
- Kiểm tra PostgreSQL đã chạy chưa
- Kiểm tra thông tin kết nối trong `.env`
- Đảm bảo database đã được tạo và schema đã được chạy

### Lỗi API keys
- Kiểm tra API keys trong file `.env`
- Một số nguồn có thể không cần API key (như URLHaus)
- Kiểm tra rate limits của các API

### Lỗi MISP
- Kiểm tra URL và API key trong `.env`
- Đảm bảo MISP instance có thể truy cập được

## 📄 License

Dự án này dành cho mục đích học tập và nghiên cứu.

