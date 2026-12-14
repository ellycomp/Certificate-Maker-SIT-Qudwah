-- Pengaturan nomor awal piagam/sertifikat per unit dan tahun.
-- Hanya service role Edge Function yang mengakses tabel ini.
create table if not exists public.certificate_number_settings (
  unit text not null check (unit in ('SDITQ', 'KBITQ')),
  year integer not null,
  start_number integer not null default 1 check (start_number >= 1 and start_number <= 999999),
  updated_at timestamptz not null default now(),
  primary key (unit, year)
);

alter table public.certificate_number_settings enable row level security;
