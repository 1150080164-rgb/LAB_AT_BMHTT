# LAB 2 - MÃ HÓA ĐỐI XỨNG HIỆN ĐẠI

## Thông tin sinh viên
- **Họ và tên:** Nguyễn Quốc Yên
- **MSSV:** 1150080164
- **Lớp:** 11-CNPM2
- **Giảng viên hướng dẫn:** ThS. Phạm Trọng Huynh
- **Video demo:** https://youtu.be/rtr8qq9_P1c

## Cấu trúc thư mục
- `code/`: Mã nguồn dự án Maven Java Swing (`LAB2_MaHoaHienDai`, gồm `pom.xml`, các tệp `.java` và `.form`).
- `csdl/`: Các tệp SQL sạch (`01_Tao_CSDL.sql`, `03_Kiem_Tra_Du_Lieu.sql`). Không chứa tài khoản hay mật khẩu SQL Server.
- `LAB2_Python/`: Chương trình Python AES-256-CBC (`aes_cbc_gui.py`).
- `BaoCao_LAB2_MaHoaHienDai_NguyenQuocYen_1150080164.docx`: Báo cáo thực hành kèm đầy đủ hình ảnh kết quả kiểm thử.

## Hướng dẫn chạy chương trình

### 1. Thiết lập SQL Server
1. Mở SSMS và chạy tệp `csdl/01_Tao_CSDL.sql` để tạo CSDL `LAB2_MaHoaHienDai` cùng 2 bảng `dbo.app_users` và `dbo.crypto_history`.
2. Bật chế độ **Mixed Mode**, mở TCP/IP cổng **14333** và tạo tài khoản SQL Server cục bộ trên máy thực hành để kết nối.

### 2. Chạy ứng dụng Java (NetBeans)
1. Mở thư mục dự án trong `code/` bằng **Apache NetBeans** (JDK 17+).
2. Nhấp chuột phải dự án chọn **Clean and Build** (`Shift + F11`) để Maven tải thư viện `mssql-jdbc` và `bcprov-jdk18on`.
3. Chạy form `frm_KetNoiSQL.java` (`Shift + F6`) để kiểm tra kết nối SQL Server, sau đó chạy từng form bài thực hành (`frm_DES`, `frm_TripleDES`, `frm_RC4`, `frm_LichSu`).

### 3. Chạy chương trình Python (AES-256-CBC)
Mở Command Prompt tại thư mục `LAB2_Python` và chạy:
```bash
py -m pip install cryptography
py aes_cbc_gui.py --self-test
py aes_cbc_gui.py
