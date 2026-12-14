import { createClient } from "npm:@supabase/supabase-js@2";

// =====================================================
// 1. KONFIGURASI
// =====================================================

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY")!;

const GOOGLE_CLIENT_ID = Deno.env.get("GOOGLE_CLIENT_ID");
const GOOGLE_CLIENT_SECRET = Deno.env.get("GOOGLE_CLIENT_SECRET");
const GOOGLE_REFRESH_TOKEN = Deno.env.get("GOOGLE_REFRESH_TOKEN");
const GOOGLE_DRIVE_FOLDER_ID = Deno.env.get("GOOGLE_DRIVE_FOLDER_ID");

const PUBLIC_VERIFY_URL = Deno.env.get("PUBLIC_VERIFY_URL");

const ADMIN_EMAILS = (Deno.env.get("ADMIN_EMAILS") || "")
  .split(",")
  .map((email) => email.trim().toLowerCase())
  .filter(Boolean);

const supabase = createClient(
  SUPABASE_URL,
  SERVICE_ROLE_KEY,
  {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  },
);

const authClient = createClient(
  SUPABASE_URL,
  ANON_KEY,
  {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  },
);

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};

// =====================================================
// 2. FUNGSI UMUM
// =====================================================

function response(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });
}

function clean(value: unknown): string {
  return String(value ?? "").trim();
}

function validateName(name: string) {
  if (!name) {
    throw new Error("Nama penerima wajib diisi.");
  }
}

function validateHash(hash: string) {
  if (!/^[a-f0-9]{64}$/i.test(hash)) {
    throw new Error("Hash SHA-256 tanda tangan tidak valid.");
  }
}

function safeFileName(name: string) {
  return name
    .replace(/[^\w\- ]/g, "")
    .trim()
    .replace(/\s+/g, "_") || "Penerima";
}

// =====================================================
// 3. AUTENTIKASI ADMINISTRATOR
// =====================================================

async function requireAdmin(req: Request) {
  const authorization = req.headers.get("Authorization");

  if (!authorization?.startsWith("Bearer ")) {
    throw new Error("Silakan login sebagai administrator.");
  }

  const token = authorization.substring(7);

  const { data, error } = await authClient.auth.getUser(token);

  if (error || !data.user) {
    throw new Error("Sesi administrator tidak valid.");
  }

  const email = (data.user.email || "").toLowerCase();

  if (!ADMIN_EMAILS.includes(email)) {
    throw new Error("Akun tidak memiliki izin administrator.");
  }

  return data.user;
}

// =====================================================
// 4. GOOGLE DRIVE AUTHENTICATION
// =====================================================

async function googleAccessToken(): Promise<string> {
  if (
    !GOOGLE_CLIENT_ID ||
    !GOOGLE_CLIENT_SECRET ||
    !GOOGLE_REFRESH_TOKEN
  ) {
    throw new Error(
      "Konfigurasi Google Drive belum lengkap.",
    );
  }

  const result = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        client_id: GOOGLE_CLIENT_ID,
        client_secret: GOOGLE_CLIENT_SECRET,
        refresh_token: GOOGLE_REFRESH_TOKEN,
        grant_type: "refresh_token",
      }),
    },
  );

  const data = await result.json();

  if (!result.ok) {
    console.error("Google OAuth error:", data);
    throw new Error("Gagal mengakses Google Drive.");
  }

  return data.access_token;
}

// =====================================================
// 5. UPLOAD PDF KE GOOGLE DRIVE
// =====================================================

async function uploadToDrive(
  base64: string,
  fileName: string,
) {
  if (!GOOGLE_DRIVE_FOLDER_ID) {
    throw new Error("Folder Google Drive belum dikonfigurasi.");
  }

  const accessToken = await googleAccessToken();

  const cleanBase64 = base64.replace(
    /^data:application\/pdf;base64,/,
    "",
  );

  const binary = Uint8Array.from(
    atob(cleanBase64),
    (character) => character.charCodeAt(0),
  );

  if (binary.length > 10 * 1024 * 1024) {
    throw new Error("Ukuran PDF melebihi batas 10 MB.");
  }

  const boundary = "certificate_maker_boundary";

  const metadata = {
    name: fileName,
    mimeType: "application/pdf",
    parents: [GOOGLE_DRIVE_FOLDER_ID],
  };

  const encoder = new TextEncoder();

  const metadataPart =
    `--${boundary}\r\n` +
    "Content-Type: application/json; charset=UTF-8\r\n\r\n" +
    JSON.stringify(metadata) +
    "\r\n";

  const fileHeader =
    `--${boundary}\r\n` +
    "Content-Type: application/pdf\r\n\r\n";

  const closing = `\r\n--${boundary}--`;

  const multipartBody = new Uint8Array(
    encoder.encode(metadataPart).length +
    encoder.encode(fileHeader).length +
    binary.length +
    encoder.encode(closing).length,
  );

  let offset = 0;
  for (const part of [encoder.encode(metadataPart), encoder.encode(fileHeader), binary, encoder.encode(closing)]) {
    multipartBody.set(part, offset);
    offset += part.length;
  }

  const uploadResult = await fetch(
    "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,webViewLink",
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": `multipart/related; boundary=${boundary}`,
      },
      body: multipartBody,
    },
  );

  const file = await uploadResult.json();

  if (!uploadResult.ok) {
    console.error("Drive upload error:", file);
    throw new Error("Gagal menyimpan PDF ke Google Drive.");
  }

  const permissionResult = await fetch(
    `https://www.googleapis.com/drive/v3/files/${file.id}/permissions`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        role: "reader",
        type: "anyone",
      }),
    },
  );

  if (!permissionResult.ok) {
    console.error(
      "Drive permission error:",
      await permissionResult.text(),
    );

    throw new Error(
      "PDF tersimpan tetapi pengaturan akses publik gagal.",
    );
  }

  return {
    id: file.id,
    name: file.name,
    url:
      file.webViewLink ||
      `https://drive.google.com/file/d/${file.id}/view`,
  };
}

// =====================================================
// 6. HAPUS FILE GOOGLE DRIVE
// =====================================================

async function trashDriveFile(fileId: string) {
  if (!fileId) return;

  const accessToken = await googleAccessToken();

  const result = await fetch(
    `https://www.googleapis.com/drive/v3/files/${fileId}`,
    {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ trashed: true }),
    },
  );

  if (!result.ok) {
    console.error("Drive trash error:", await result.text());
    throw new Error("Gagal memindahkan PDF ke sampah Google Drive.");
  }
}

// =====================================================
// 7. NOMOR PIAGAM OTOMATIS
// =====================================================

async function nextCertificateNumber(unit: string) {
  const year = new Date().getFullYear();
  const month = new Date().getMonth() + 1;
  const romanMonths = ["", "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII"];

  const { data: setting, error: settingError } = await supabase
    .from("certificate_number_settings")
    .select("start_number")
    .eq("unit", unit)
    .eq("year", year)
    .maybeSingle();
  if (settingError) throw new Error(settingError.message);

  // Hanya nomor dari sertifikat aktif/PENDING yang menghalangi penerbitan ulang.
  const { data, error } = await supabase
    .from("certificates")
    .select("certificate_number")
    .ilike("certificate_number", `%/${unit}/SR/%/${year}`)
    .neq("verification_status", "DICABUT");

  if (error) throw new Error(error.message);

  const used = new Set<number>();
  for (const row of data || []) {
    const match = String(row.certificate_number).match(/^([0-9]+)\//);
    if (match) used.add(Number(match[1]));
  }

  let sequence = Math.max(1, Number(setting?.start_number || 1));
  while (used.has(sequence)) sequence++;

  return `${String(sequence).padStart(3, "0")}/${unit}/SR/${romanMonths[month]}/${year}`;
}

// =====================================================
// 8. PERSIAPAN VERIFIKASI
// =====================================================

async function prepareVerification(data: Record<string, unknown>) {
  const name = clean(data.name);
  validateName(name);

  const unit = clean(data.unit).toUpperCase();
  if (unit !== "SDITQ" && unit !== "KBITQ") {
    throw new Error("Unit harus SDITQ atau KBITQ.");
  }

  const signatureHash = clean(data.signatureHash).toLowerCase();
  validateHash(signatureHash);

  const certificateNumber = await nextCertificateNumber(unit);
  const verificationYear = new Date().getFullYear();
  const token = crypto.randomUUID().replace(/-/g, "");
  const verificationUrl = `https://ellycomp.github.io/Certificate-Maker-SIT-Qudwah/verify.html?t=${encodeURIComponent(token)}`;

  // Alokasi kode dan INSERT dilakukan dalam satu transaksi PostgreSQL
  // agar penerbitan bersamaan tidak mendapatkan kode yang sama.
  const { data: inserted, error } = await supabase.rpc(
    "prepare_certificate_with_verification_code",
    {
      p_unit: unit,
      p_recipient_name: name,
      p_certificate_type: clean(data.kind || "PIAGAM PENGHARGAAN"),
      p_certificate_number: certificateNumber,
      p_place_and_date: clean(data.date),
      p_signer_position: clean(data.position),
      p_signer_name: clean(data.signer),
      p_signer_niy: clean(data.niy),
      p_signature_hash: signatureHash,
      p_verification_token: token,
      p_verification_url: verificationUrl,
    },
  );

  if (error) throw new Error(error.message);
  if (!inserted?.id || !inserted?.verification_code) {
    throw new Error("Database tidak mengembalikan data kode verifikasi.");
  }
  const verificationCode = String(inserted.verification_code);

  return {
    id: inserted.id,
    token,
    number: certificateNumber,
    verificationCode,
    verifyUrl: verificationUrl,
  };
}

// =====================================================
// 9. SIMPAN SERTIFIKAT
// =====================================================

async function saveCertificate(data: Record<string, unknown>) {
  const token = clean(data.token);
  const name = clean(data.name);
  const signatureHash = clean(data.signatureHash).toLowerCase();
  validateName(name);
  validateHash(signatureHash);

  const { data: record, error } = await supabase
    .from("certificates")
    .select("id,recipient_name,signature_hash,verification_status")
    .eq("verification_token", token)
    .maybeSingle();

  if (error) throw new Error(error.message);
  if (!record) throw new Error("Token verifikasi tidak ditemukan.");
  if (record.verification_status !== "PENDING") throw new Error("Token sudah digunakan atau tidak berstatus PENDING.");
  if (record.recipient_name !== name) throw new Error("Nama penerima tidak cocok.");
  if (record.signature_hash.toLowerCase() !== signatureHash) throw new Error("Hash tanda tangan tidak cocok.");

  const pdfBase64 = clean(data.pdfBase64);
  if (!pdfBase64) throw new Error("Data PDF tidak ditemukan.");

  const fileName = `Piagam_${safeFileName(name)}_${Date.now()}.pdf`;
  const file = await uploadToDrive(pdfBase64, fileName);

  const { error: updateError } = await supabase
    .from("certificates")
    .update({
      verification_status: "VALID",
      google_drive_file_id: file.id,
      pdf_url: file.url,
    })
    .eq("id", record.id)
    .eq("verification_status", "PENDING");

  if (updateError) {
    try { await trashDriveFile(file.id); } catch (e) { console.error(e); }
    throw new Error(updateError.message);
  }

  return {
    success: true,
    fileName: file.name,
    fileId: file.id,
    fileUrl: file.url,
    verifyUrl: `${PUBLIC_VERIFY_URL}?verify=${encodeURIComponent(token)}`,
  };
}

// =====================================================
// 10. VERIFIKASI SERTIFIKAT
// =====================================================

async function verifyCertificate(token: string) {
  if (!token) throw new Error("Token verifikasi tidak tersedia.");

  const { data, error } = await supabase
    .from("certificates")
    .select("recipient_name,certificate_type,certificate_number,place_and_date,signer_position,signer_name,signer_niy,verification_status,pdf_url")
    .eq("verification_token", token)
    .maybeSingle();

  if (error) throw new Error(error.message);
  if (!data) return { valid: false, status: "NOT_FOUND", message: "Piagam tidak ditemukan." };
  if (data.verification_status !== "VALID") {
    return { valid: false, status: data.verification_status, message: "Piagam belum valid atau telah dicabut." };
  }

  return { valid: true, ...data };
}

// =====================================================
// 11. RIWAYAT SERTIFIKAT
// =====================================================

async function getCertificateHistory() {
  const { data, error } = await supabase
    .from("certificates")
     .select("id,created_at,recipient_name,certificate_type,certificate_number,verification_code,verification_status,pdf_url,verification_token")
    .order("created_at", { ascending: false });

  if (error) throw new Error(error.message);

  return (data || []).map((row) => ({
    token: row.verification_token,
    verificationCode: row.verification_code,
    date: row.created_at,
    name: row.recipient_name,
    kind: row.certificate_type,
    number: row.certificate_number,
    status: row.verification_status,
    pdf: row.pdf_url,
  }));
}

// =====================================================
// 12. HAPUS RIWAYAT SERTIFIKAT
// =====================================================

async function deleteCertificateHistory(token: string) {
  const { data: record, error } = await supabase
    .from("certificates")
     .select("id,google_drive_file_id")
    .eq("verification_token", token)
    .maybeSingle();

  if (error) throw new Error(error.message);
  if (!record) throw new Error("Riwayat sertifikat tidak ditemukan.");

  if (record.google_drive_file_id) {
    await trashDriveFile(record.google_drive_file_id);
  }

  const { error: deleteError } = await supabase
    .from("certificates")
    .delete()
    .eq("id", record.id);

  if (deleteError) throw new Error("PDF sudah dipindahkan ke Sampah, tetapi penghapusan database gagal: " + deleteError.message);
  return { success: true, deletedCount: 1 };
}

// =====================================================
// 13. HAPUS SEMUA RIWAYAT
// =====================================================

async function clearCertificateHistory() {
  const { data, error } = await supabase
    .from("certificates")
    .select("id,google_drive_file_id");

  if (error) throw new Error(error.message);

  for (const row of data || []) {
    if (row.google_drive_file_id) {
      await trashDriveFile(row.google_drive_file_id);
    }
  }

  // Hapus permanen semua baris, termasuk yang sebelumnya sudah berstatus DICABUT.
  const { error: deleteError, count } = await supabase
    .from("certificates")
    .delete({ count: "exact" })
    .not("id", "is", null);

  if (deleteError) throw new Error("PDF telah diproses, tetapi penghapusan database gagal: " + deleteError.message);
  return { success: true, deletedCount: count ?? (data || []).length };
}

// =====================================================
// 14. TAUTAN APLIKASI
// =====================================================

async function resetCertificateNumber(data: Record<string, unknown>) {
  const unit = clean(data.unit).toUpperCase();
  const year = new Date().getFullYear();
  const requestedStart = Number(data.startNumber ?? 1);
  const startNumber = Number.isInteger(requestedStart) && requestedStart >= 1 && requestedStart <= 999999
    ? requestedStart
    : 1;

  if (unit !== "SDITQ" && unit !== "KBITQ") {
    throw new Error("Unit harus SDITQ atau KBITQ.");
  }

  // Ambil dahulu seluruh nomor tahun berjalan untuk unit terpilih.
  // Pencabutan dilakukan pada semua baris, termasuk status selain VALID.
  const pattern = `%/${unit}/SR/%/${year}`;
  const { data: oldRows, error: listError } = await supabase
    .from("certificates")
    .select("id,certificate_number,verification_status")
    .ilike("certificate_number", pattern);
  if (listError) throw new Error("Gagal membaca nomor lama: " + listError.message);

  const ids = (oldRows || []).map((row) => row.id).filter(Boolean);
  if (ids.length) {
    const { error: revokeError } = await supabase
      .from("certificates")
      .update({ verification_status: "DICABUT" })
      .in("id", ids);
    if (revokeError) throw new Error("Gagal mencabut sertifikat lama: " + revokeError.message);
  }

  const now = new Date().toISOString();
  const { error: settingError } = await supabase
    .from("certificate_number_settings")
    .upsert(
      { unit, year, start_number: startNumber, updated_at: now },
      { onConflict: "unit,year" },
    );
  if (settingError) throw new Error("Status sertifikat lama telah diproses, tetapi pengaturan nomor gagal: " + settingError.message);

  // Baca ulang pengaturan agar server memastikan nilai reset tersimpan.
  const { data: savedSetting, error: verifyError } = await supabase
    .from("certificate_number_settings")
    .select("start_number")
    .eq("unit", unit)
    .eq("year", year)
    .maybeSingle();
  if (verifyError) throw new Error("Gagal memverifikasi pengaturan nomor: " + verifyError.message);
  if (Number(savedSetting?.start_number) !== startNumber) {
    throw new Error("Pengaturan nomor belum tersimpan sesuai nilai reset.");
  }

  return {
    success: true,
    unit,
    year,
    startNumber,
    revokedCount: ids.length,
    message: `RESET BERHASIL. ${ids.length} riwayat sertifikat ${unit} tahun ${year} dicabut. Nomor penerbitan berikutnya dimulai dari ${String(startNumber).padStart(3, "0")}.`,
  };
}

async function getAppLinks() {
  return {
    supabaseUrl: SUPABASE_URL,
    driveFolder: `https://drive.google.com/drive/folders/${GOOGLE_DRIVE_FOLDER_ID}`,
  };
}

// =====================================================
// 15. SERVER UTAMA
// =====================================================

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const url = new URL(req.url);

    // VERIFIKASI PUBLIK MELALUI QR-CODE
    if (
      req.method === "GET" &&
      (
        url.searchParams.has("token") ||
        url.searchParams.has("verify")
      )
    ) {
      const token =
        url.searchParams.get("token") ||
        url.searchParams.get("verify");

      if (!token) {
        return response({
          success: false,
          error: "Token tidak tersedia.",
        }, 400);
      }

      const result = await verifyCertificate(token);

      return response({
        success: true,
        data: result,
      });
    }

    if (req.method !== "POST") {
      return response({
        success: false,
        error: "Metode tidak didukung.",
      }, 405);
    }

    const body = await req.json();

    // VERIFIKASI PUBLIK
    if (body.action === "verify") {
      const result = await verifyCertificate(
        clean(body.token),
      );

      return response({
        success: true,
        data: result,
      });
    }

    // OPERASI ADMINISTRATOR
    await requireAdmin(req);

    let result: unknown;

    switch (body.action) {
      case "prepare":
      case "prepareVerification":
        result = await prepareVerification(body.data || {});
        break;

      case "save":
      case "saveCertificate":
        result = await saveCertificate(body.data || {});
        break;

      case "history":
      case "getCertificateHistory":
        result = await getCertificateHistory();
        break;

      case "delete":
      case "deleteCertificateHistory":
        result = await deleteCertificateHistory(
          clean(body.token),
        );
        break;

      case "clear":
      case "clearCertificateHistory":
        result = await clearCertificateHistory();
        break;

      case "resetNumbers":
        result = await resetCertificateNumber(body.data || {});
        break;

      case "links":
      case "getAppLinks":
        result = await getAppLinks();
        break;

      default:
        return response({
          success: false,
          error: "Perintah tidak dikenal.",
        }, 400);
    }

    return response({
      success: true,
      data: result,
    });

  } catch (error) {
    console.error("Certificate API:", error);

    const message = error instanceof Error
      ? error.message
      : "Terjadi kesalahan server.";

    const status =
      message.includes("login") ||
      message.includes("Sesi") ||
      message.includes("izin administrator")
        ? 401
        : 400;

    return response({
      success: false,
      error: message,
    }, status);
  }
});