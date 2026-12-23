# repoguard

Pemindai statis repositori GitHub (atau path lokal) sebelum kamu menginstallnya.
Alat ini mendeteksi pola mencurigakan seperti unduh-eksekusi, payload terenkrip,
script lifecycle `install`/`postinstall`, kunci/ token bocor, biner komited, dan
simpanan paksa di shell/cron.

**repoguard tidak menjalankan skrip, build, atau instalasi dari repo.** Ia hanya
mengklone ke direktori sementara dan membaca file.

## Cara cepat

Butuh `python3` 3.10+ dan `git`. Tidak ada dependensi pip.

```bash
python3 repoguard.py https://github.com/owner/repo
```

Kalau repo-nya sudah diklone:

```bash
python3 repoguard.py /path/to/repo
```

Output JSON untuk otomasi/CI:

```bash
python3 repoguard.py https://github.com/owner/repo --json > report.json
```

Atau simpan file dan tetap lihat ringkasannya:

```bash
python3 repoguard.py https://github.com/owner/repo --json-out report.json
```

Opsi lain:

```text
--keep              Simpan repo hasil klone untuk inspeksi manual
--max-files N       Batas jumlah file (default 20000)
--max-bytes N       Batas total byte yang dibaca (default 500 MB)
--no-metadata       Lewati API GitHub
--exclude PATTERN   Lewati path yang cocok (fnmatch, boleh diulang)
--version           Tampilkan versi
```

Berhenti dan jangan install jika verdict `HIGH_RISK`.

## Windows

Butuh [Python 3.10+](https://www.python.org/downloads/) dan [Git for Windows](https://git-scm.com/download/win) (agar `git` tersedia di PATH).

```powershell
py repoguard.py https://github.com/owner/repo
py repoguard.py C:\path\to\repo --json > report.json
```

Di Windows tidak ada bit eksekusi, jadi file tersembunyi dinilai berbahaya dari ekstensinya
(`.bat`, `.ps1`, `.vbs`, ...); `.env` tetap dilaporkan `MEDIUM`. Output dipaksa UTF-8
saat stream di-redirect supaya tidak gagal dengan codepage lama.

## Scan sendiri (self-scan)

Menjalankan repoguard ke source code-nya sendiri **tidak akan** menghasilkan `CLEAN`, dan itu wajar:
definisi rule berisi pola berbahaya sebagai string, README mendokumentasikan contoh `curl | bash`,
dan fixture test sengaja berisi payload. Itu bukan malware di repo ini.

- `--exclude 'test_*.py' --exclude 'README.md' --exclude '.github/workflows/tests.yml'` membuang
  dokumentasi, fixture test, dan fixture CI (job `package` sengaja memuat contoh `curl | bash`).
- Jangan mengecualikan `repoguard.py` kalau kamu ingin memindai inti tools; temuan self-referential
  di definisi rule memang diharapkan.
- Untuk CI, gunakan fixture bersih/kotor yang terkontrol lewat unit test
  (`python3 -m unittest`), bukan menjanjikan self-scan source = `CLEAN`.

`SECURITY.md` juga menjelaskan bahwa pola di README/test/fixture repo ini bukan kerentanan.

## Verdict dan kode keluar

| Verdict | Arti | Kode keluar |
|---|---|---|
| `HIGH_RISK` | Ada temuan kritikal/tinggi. Jangan install; tinjau dulu. | 2 |
| `SUSPICIOUS` | Ada temuan medium. Bisa sah (mis. `pickle`, `pull_request_target`), jadi wajib dibaca konteksnya. | 1 |
| `INCOMPLETE` | Pindai tidak selesai: batas file/byte tercapai, metadata GitHub gagal diambil, atau tidak ada file yang bisa dipindai. Jangan anggap bersih. | 3 |
| `CLEAN` | Tidak ada temuan medium ke atas menurut heuristik. **Bukan jaminan mutlak.** | 0 |

Kode keluar 3 juga dipakai untuk error (mis. repo tidak ditemukan / git clone gagal).

## Apa yang dipindai

- **Eksekusi remote:** `curl … | bash`, `wget … | sh`, `base64 -d | sh`,
  `eval` hasil base64, PowerShell `IEX`/`-EncodedCommand`, `certutil`,
  `bitsadmin`, `mshta`, `regsvr32` dari URL, pola reverse shell.
- **Payload terenkrip:** blob base64/hex panjang yang berdekatan dengan
  `eval`/`exec`/`atob`/decode; banyak escape `\xHH`/`\uXXXX`.
- **Install hooks:** `preinstall`, `install`, `postinstall`, `prepare`, dan
  lifecycle npm lain; `setup.py`; script `install.sh`/`bootstrap.sh` di root.
- **Bahasa:** Python, JavaScript/TypeScript, PowerShell, shell/Batch, PHP, Ruby,
  Java/Kotlin, plus pola umum di YAML/workflow.
- **Exfil/secret:** webhook Discord, Telegram bot, URL langsung ke IP, paste/transfer
  file, kunci privat, AWS access key, token GitHub/Slack.
- **File:** biner/eksekusi komited, file tersembunyi yang bisa dieksekusi,
  `.env`, symlink menuju luar repo, file sangat besar, symlink/submodule.
- **Metadata GitHub:** usia repo, bintang/forks, status fork/archive, lisensi,
  ukuran repo. Repo baru + sedikit populer ditandai medium.

Temuan disusun dari kritikal/tinggi/sedang, lalu info/rendah. Setiap temuan punya
file, baris, dan potongan baris (token/sekret diredaksi).

## Batasan penting

- Ini **analisis statis/heuristik**, bukan sandbox dan bukan analisis dinamis.
  Malware yang terpaket/terenkrip, protokol custom, atau abuso yang terlihat
  sah bisa lolos.
- Hanya tree cabang default hasil `git clone --depth 1`. **Riwayat git, branch
  lain, submodule, dan isi `node_modules`/virtualenv tidak dipindai** (kadang
  tetap ditandai sebagai temuan).
- **Dependency tidak dipindai.** Malware di `npm install`/`pip install` dependencies
  tetap bisa merusak mesin kamu setelah instal.
- `MEDIUM` dan `LOW` memang bisa berasal dari kode sah. Contoh: `pickle.loads`,
  `child_process`, `pull_request_target`, atau URL IP di dokumentasi. Baca
  konteksnya, jangan langsung menghukum repo.
- API GitHub tanpa token punya limit; jika metadata gagal diambil (mis. repo
  private atau rate limit), hasil ditandai `INCOMPLETE` (exit 3), bukan `CLEAN`.
  Pakai `--no-metadata` jika kamu sadar hanya mengandalkan pemindaian file.
  Output JSON menyertakan `metadata_status`: `ok`, `skipped`, `not_applicable`,
  atau `error`; verdict `CLEAN` tanpa metadata diberi label "FILE SAJA".
- `.repoguardignore` milik repo yang dipindai **sengaja tidak dihormati**; kalau
  dihormati, repo jahat bisa menyembunyikan file dari pemindaian. Hanya
  `--exclude` eksplisit dari command line yang dipakai.
- `--exclude` hanya melewati file/direktori yang cocok; temuan repo-level
  (mis. `node_modules/` tercommit, submodule) dan metadata GitHub tetap dilaporkan.
- Tool ini belum diuji menyeluruh pada semua bahasa/format. Perlakukan hasilnya
  sebagai alat triage, bukan bukti mutlak.

## Alur kerja yang lebih aman

1. Jalankan repoguard. Jika `HIGH_RISK`, jangan instal.
2. Jika `PERLU REVIEW`, baca setiap temuan dan konteksnya. Cek repositori resmi,
   maintainer, issue, dan rekap release. Perhatikan apakah pola itu memang
   diperlukan fungsi tersebut.
3. Untuk repo berisiko, jalankan di VM/container dengan snapshot, user terpisah,
   tanpa credential penting, dan pemantauan jaringan. Jangan jalankan sebagai root.
4. Kalau harus memasang paket, utamakan wheel/binario resmi yang sudah di-build,
   lockfile, dan versi terkunci. `npm install --ignore-scripts` dan opsi serupa
   dapat menekan eksekusi hook, tetapi bisa merusak fitur dan **bukan** jaminan
   terhadap dependency lain. Review script build sebelum memaksa jalan.
5. Simpan backup, aktifkan 2FA, dan pertimbangkan sandbox network terpisah.
6. Jika menemukan indikasi malware, jangan eksekusi; laporkan ke maintainer/GitHub
   dan bersihkan lingkungan yang terpapar.

Alat alternatif/pendukung yang bisa dibandingkan: GuardDog (PyPI/npm), OSV,
OpenSSF Scorecard, advisory GitHub, dan VirusTotal untuk file/URL. repoguard
fokus pada pemindaian tree repo secara statis.

## Development

```bash
python3 -m unittest -v
```

Files:

- `repoguard.py` — scanner utama (stdlib saja)
- `test_repoguard.py` — test fixture lokal (tanpa jaringan)
- `pyproject.toml` — metadata paket + entry point `repoguard`
- `SECURITY.md` — kebijakan pelaporan kerentanan

## Lisensi

MIT © 2026 Archeus. Lihat [`LICENSE`](LICENSE).