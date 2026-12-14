-- Allow reusing a certificate number only after the older record is revoked.
-- Historical rows and verification codes remain intact.
ALTER TABLE public.certificates
  DROP CONSTRAINT IF EXISTS certificates_certificate_number_key;

CREATE UNIQUE INDEX IF NOT EXISTS certificates_certificate_number_active_key
  ON public.certificates (certificate_number)
  WHERE verification_status <> 'DICABUT';
