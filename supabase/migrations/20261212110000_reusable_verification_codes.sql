-- Certificate Maker SIT Qudwah
-- Alokasi kode verifikasi tahunan yang aman dari penerbitan bersamaan.
-- Kode sertifikat DICABUT otomatis tersedia kembali.

create or replace function public.prepare_certificate_with_verification_code(
  p_unit text,
  p_recipient_name text,
  p_certificate_type text,
  p_certificate_number text,
  p_place_and_date text,
  p_signer_position text,
  p_signer_name text,
  p_signer_niy text,
  p_signature_hash text,
  p_verification_token text,
  p_verification_url text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_year integer;
  v_sequence integer;
  v_code text;
  v_id uuid;
begin
  -- Gunakan tahun WIB dan kunci transaksi per tahun.
  v_year := extract(year from (now() at time zone 'Asia/Jakarta'))::integer;
  perform pg_advisory_xact_lock(hashtext('sit-qudwah-verification-code-' || v_year::text));

  -- Ambil nomor terkecil yang belum dipakai oleh sertifikat aktif/PENDING.
  select candidate
    into v_sequence
  from generate_series(1, 999) as candidate
  where not exists (
    select 1
    from public.certificates c
    where c.verification_status <> 'DICABUT'
      and c.verification_code = 'QDW' || lpad(candidate::text, 3, '0') || v_year::text
  )
  order by candidate
  limit 1;

  if v_sequence is null then
    raise exception 'Nomor kode verifikasi tahun % sudah mencapai batas QDW999%.', v_year, v_year;
  end if;

  v_code := 'QDW' || lpad(v_sequence::text, 3, '0') || v_year::text;

  insert into public.certificates (
    unit,
    recipient_name,
    certificate_type,
    certificate_number,
    place_and_date,
    signer_position,
    signer_name,
    signer_niy,
    signature_hash,
    verification_token,
    verification_code,
    verification_status,
    verification_url
  ) values (
    p_unit,
    p_recipient_name,
    p_certificate_type,
    p_certificate_number,
    p_place_and_date,
    p_signer_position,
    p_signer_name,
    p_signer_niy,
    p_signature_hash,
    p_verification_token,
    v_code,
    'PENDING',
    p_verification_url
  )
  returning id into v_id;

  return jsonb_build_object('id', v_id, 'verification_code', v_code);
end;
$$;

revoke all on function public.prepare_certificate_with_verification_code(
  text, text, text, text, text, text, text, text, text, text, text
) from public, anon, authenticated;

grant execute on function public.prepare_certificate_with_verification_code(
  text, text, text, text, text, text, text, text, text, text, text
) to service_role;
