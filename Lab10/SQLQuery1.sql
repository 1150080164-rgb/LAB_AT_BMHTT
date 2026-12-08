-- Tệp 03_Kiem_Tra_Du_Lieu.sql: Chèn dữ liệu kiểm thử và truy vấn thống kê
USE LAB1_MaHoaCoDien;
GO

IF NOT EXISTS (SELECT 1 FROM dbo.LichSuMaHoa)
BEGIN
    INSERT INTO dbo.LichSuMaHoa (ThuatToan, ThaoTac, Khoa, VanBanVao, VanBanRa)
    VALUES
        (N'Caesar',     N'Encrypt', N'3',       N'HELLO',       N'KHOOR'),
        (N'Vigenere',   N'Encrypt', N'KEY',     N'HELLO',       N'RIJVS'),
        (N'Rail Fence', N'Encrypt', N'3',       N'HELLO WORLD', N'HOREL OLLWD'),
        (N'Playfair',   N'Encrypt', N'KEYWORD', N'HELLOWORLD',  N'GYIZSCOKCFBU');
END
GO

SELECT MaBanGhi, ThuatToan, ThaoTac, Khoa, VanBanVao, VanBanRa, ThoiGian
FROM dbo.LichSuMaHoa
ORDER BY MaBanGhi DESC;

SELECT ThuatToan, COUNT(*) AS SoLuot
FROM dbo.LichSuMaHoa
GROUP BY ThuatToan
ORDER BY SoLuot DESC;
GO