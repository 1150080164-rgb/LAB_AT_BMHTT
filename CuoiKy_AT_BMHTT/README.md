# Đồ án cuối kỳ - An toàn và Bảo mật Hệ thống Thông tin (DT080)

- Sinh viên: Nguyễn Quốc Yên
- MSSV: 1150080164
- Lớp: 11_ĐH_CNPM2
- Đề tài: Tự động ánh xạ finding SAST sang CWE/CAPEC và remediation

## Tóm tắt bài làm

Đề tài xây dựng pipeline bằng Python để đọc cảnh báo SAST từ Bandit và Ruff, chuẩn hóa dữ liệu rồi ánh xạ tự động sang danh mục CWE/CAPEC của MITRE kèm hướng dẫn sửa lỗi (remediation).

Bài làm thử nghiệm và so sánh 5 phương pháp (M1 đến M5) trên 3 bộ dữ liệu MITRE CWE-CAPEC, NIST NVD CVE và OWASP Benchmark Python, đồng thời chạy suy luận trên 1.085 cảnh báo SAST thực tế. Kết quả được lưu trong SQLite và hiển thị trên dashboard Streamlit để chuyên gia xem giải thích XAI, duyệt hoặc chỉnh sửa lại nhãn.

## Nội dung trong thư mục

- `CuoiKy_DT080_1150080164_NguyenQuocYen.zip`: toàn bộ mã nguồn (`src/`, `scripts/`, `tests/`), dữ liệu và CSDL SQLite (`data/`), kết quả thực nghiệm và biểu đồ (`results/`), hình sơ đồ (`docs/diagrams/`), tài liệu đối chiếu (`docs/`), file Excel biểu đồ và slide (`tables_and_slides/`).
- Link sơ đồ (Google Drive): https://drive.google.com/file/d/1H9vVhGiZKsoXcBPJtyaFJ7rro9e7vRp_/view?usp=sharing

## Cách chạy nhanh

Giải nén file zip, mở PowerShell tại thư mục vừa giải nén rồi chạy:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-lock.txt
python -m src.pipeline
python -m pytest -q
python -m streamlit run .\src\dashboard.py
```
