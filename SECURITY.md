# Security Policy

## Versi yang didukung

Hanya rilis terbaru seri 1.x yang menerima perbaikan keamanan.

## Melaporkan kerentanan

**Jangan** membuka issue publik untuk masalah keamanan. Gunakan private
vulnerability reporting di tab Security repositori ini
(https://github.com/Archeuz/repoguard/security/advisories) atau hubungi
maintainer lewat GitHub.

Sertakan sebisa mungkin:

- versi repoguard dan sistem operasi,
- langkah reproduksi,
- dampak yang mungkin (mis. bypass deteksi, kebocoran sekret, command injection),
- proof of concept bila ada.

Maintainer akan berusaha mengonfirmasi dalam 7 hari dan mengirim update
sampai perbaikan dirilis. Kamu akan diberi kredit di advisory kecuali meminta
sebaliknya.

## Cakupan yang relevan

repoguard adalah pemindai statis dan tidak mengeksekusi kode dari repositori
yang dipindai. Contoh laporan yang relevan:

- bypass rule yang membuat pola berbahaya lolos padahal jelas ada,
- sekret/token bocor ke output laporan (manusia maupun JSON),
- command injection lewat argumen atau URL yang diteruskan ke `git`,
- DoS (file raksasa, path aneh, symlink, jumlah file ekstrem),
- penanganan direktori klon sementara yang tidak aman.

## Yang bukan kerentanan

- False positive/negative heuristik biasa tanpa bypass yang jelas (laporkan
  sebagai bug di Issues).
- Pola berbahaya yang terdeteksi di README, test, atau fixture repo ini
  sendiri.
- Hasil `MEDIUM`/`LOW` dari kode yang sah.

## Praktik aman saat memakai

repoguard hanya alat triage, bukan sandbox. Untuk repo berisiko, tetap jalankan
di VM/container dengan snapshot, tanpa credential penting, dan jangan jalankan
skrip instalasi sebelum meninjaunya.
