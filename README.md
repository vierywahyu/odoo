# Odoo 20

Repository konfigurasi Docker, modul custom, dan alur CI/CD Odoo 20.

## Struktur Repository

- `custom_addons/`: seluruh modul custom Odoo 20 (disalin ke `/opt/odoo/custom_addons` saat build image)
- `config/odoo.conf`: konfigurasi runtime Odoo (`proxy_mode = True`)
- `Dockerfile`: membangun image dari `odoo:20.0`, memasang `requirements.txt`, dan menyalin `custom_addons/`
- `docker-compose.yml`: stack layanan `odoo` dan `postgres:16-alpine` dengan volume persisten
- `requirements.txt`: daftar paket Python tambahan jika dibutuhkan oleh modul di `custom_addons/`
- `scripts/`: entrypoint auto-sync yang meng-install modul baru dan meng-upgrade modul yang berubah di `custom_addons/` saat container menyala
- `.coderabbit.yaml`: konfigurasi review otomatis CodeRabbit untuk Pull Request ke branch `staging`

## Aturan Branch dan Alur Pengembangan

Tidak ada developer yang boleh melakukan `git push` langsung ke `main` maupun `staging`. Perubahan ke `staging` direview otomatis oleh CodeRabbit, sedangkan promosi dari `staging` ke `main` wajib disetujui oleh reviewer.

1. Pastikan branch `staging` lokal selalu terbaru:
   ```bash
   git checkout staging
   git pull origin staging
   ```
2. Buat branch baru dari `staging` sesuai jenis pekerjaan:
   - `feat/<nama-fitur>` untuk fitur atau modul baru (contoh: `feat/invoice-report`)
   - `fix/<nama-bug>` untuk perbaikan bug (contoh: `fix/tax-rounding`)
   - `chore/<nama-tugas>` untuk konfigurasi, dokumentasi, atau pemeliharaan (contoh: `chore/update-requirements`)
3. Kerjakan perubahan di branch tersebut dengan pesan commit yang ringkas dan jelas (gunakan awalan `feat:`, `fix:`, `chore:`, atau `docs:`).
4. Push branch fitur ke GitHub, lalu buka Pull Request dengan target branch `staging`:
   ```bash
   git push -u origin feat/<nama-fitur>
   ```
5. Pastikan check CI (`validate`) berstatus hijau. Sebelum merge ke `staging`, penuhi salah satu syarat review berikut pada commit terbaru:
   - Review otomatis CodeRabbit selesai dengan status `Review completed` (bukan `Review skipped` atau `Review rate limited`).
   - Sebagai pengganti syarat `Review completed` CodeRabbit apabila CodeRabbit belum mereview, dilewati (`Review skipped`), atau terkena batas kuota (`Review rate limited`): review dari reviewer manusia telah selesai.

   Pastikan juga seluruh komentar review yang ada di Pull Request (baik dari CodeRabbit, termasuk dari commit sebelumnya, maupun dari reviewer manusia) sudah diselesaikan sebelum merge ke `staging`.
6. Setelah hasil di `staging` selesai diuji, buka Pull Request dari `staging` ke `main`. PR ke `main` wajib berasal dari `staging` dan wajib disetujui oleh reviewer.
7. Merge ke `main` akan memicu build dan deployment otomatis ke lingkungan produksi.

## Aturan Membuat Fitur atau Modul Odoo Baru

- Letakkan setiap modul baru di dalam `custom_addons/<nama_modul>/` lengkap dengan `__manifest__.py` (gunakan format versi `20.0.x.y.z`, cantumkan `license` dan `depends` yang akurat).
- Anda tidak perlu mengubah `Dockerfile` atau `docker-compose.yml` saat menambah modul biasa.
- Jika modul memerlukan library Python eksternal, tambahkan nama paketnya di `requirements.txt`. Perubahan pada `Dockerfile` hanya dilakukan jika modul membutuhkan paket sistem Linux (`apt-get`).
- Jangan pernah melakukan commit file `.env`, password, token, filestore, atau file lokal sementara.
- Pisahkan satu Pull Request untuk satu fitur atau satu perbaikan agar mudah direview.
- Sinkronisasi modul berjalan otomatis saat container Odoo menyala setelah deploy:
  - Modul baru di `custom_addons/` otomatis ter-install ke database target (`ODOO_DB`, default `odoo`).
  - Modul yang sudah terpasang dan mengalami perubahan kode, XML, atau manifest otomatis ter-upgrade berdasarkan hash isi folder.
  - Perilaku ini dapat dikontrol lewat environment variable `ODOO_DB`, `AUTO_SYNC_ADDONS` (`true`/`false`), dan `AUTO_SYNC_EXCLUDE` (daftar nama modul dipisahkan koma).

## Checklist Sebelum Membuka Pull Request

1. Jalankan validasi syntax Python pada modul yang diubah:
   ```bash
   python3 -m compileall -q custom_addons
   ```
2. Jalankan validasi `docker-compose.yml` jika ada perubahan konfigurasi:
   ```bash
   docker compose config --quiet
   ```
3. Pastikan tidak ada file sensitif atau perubahan di luar cakupan fitur pada `git status` dan `git diff`.
4. Tuliskan ringkasan perubahan, nama modul yang terdampak, serta langkah uji coba di deskripsi Pull Request.
