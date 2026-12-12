-- RESET AWAL: sertifikat lama hanya data uji coba.
-- Tandai seluruh data sertifikat yang sudah ada sebagai DICABUT,
-- sehingga tidak muncul sebagai sertifikat aktif dan nomornya dapat digunakan ulang.
-- Baris database tetap dipertahankan sebagai jejak uji coba.
begin;

update public.certificates
set verification_status = 'DICABUT'
where verification_status is distinct from 'DICABUT';

commit;
