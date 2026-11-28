# Cài và sử dụng anti-fingerprint

CLI chạy trên Linux với Python 3.10 trở lên. Chạy CLI trong cùng môi trường với tiến trình Nginx, bằng tài khoản có quyền chỉnh cấu hình và reload instance đó. Các rule chỉ thêm header dùng Nginx chuẩn. Các rule chèn HTML cần bật [module njs](https://nginx.org/en/docs/http/ngx_http_js_module.html) có hỗ trợ bộ lọc header, body và Buffer. Đã kiểm tra với Nginx 1.28.0 và njs 0.8.10.

```sh
pipx install .
anti-fingerprint --help
anti-fingerprint list wordpress
```

## Quy trình áp dụng

Chạy `anti-fingerprint` để chọn server block và công nghệ trong terminal. Hoặc gọi trực tiếp các lệnh sau với một `server_name` trong cấu hình của bạn.

```sh
anti-fingerprint preview --site example.com --tech WordPress,Express
anti-fingerprint apply --site example.com --tech WordPress,Express
anti-fingerprint status --site example.com
anti-fingerprint rollback --site example.com
```

- `list [query]` tra catalog ngoại tuyến. Tên chính xác hiển thị dấu hiệu, module cần dùng và quan hệ `implies`. `--expand-implies` áp dụng các quan hệ này khi tạo stack.
- `preview` hiển thị diff, header, URL tài nguyên, biến JavaScript và module cần dùng. URL giả có thể trả 404 nếu website thiếu tài nguyên tương ứng. Với URL ngoài, trình duyệt có thể tải hoặc thực thi tài nguyên theo chính sách trang. Xem các URL và biến JavaScript trước khi xác nhận.
- `apply` thay bộ rule hiện tại của site, kiểm tra bằng `nginx -t` rồi reload. `--yes` bỏ qua câu hỏi xác nhận. Áp dụng lại cùng bộ rule trên cùng cấu hình cho diff rỗng.
- `status` xem những lần áp dụng hiện tại và phát hiện thay đổi thủ công trong file được quản lý.
- `rollback` quay về bộ rule trước đó. Hoàn tác lần áp dụng đầu tiên sẽ gỡ các đoạn CLI chèn. Lệnh giữ các chỉnh sửa bên ngoài đoạn đánh dấu và dừng nếu chính đoạn đánh dấu đã bị sửa. Dùng `--yes` khi chạy tự động.

Khi một tên xuất hiện trong nhiều server block, dùng mã `--block ID` do CLI hiển thị cùng file và cổng. Với instance tùy chỉnh, truyền `--config PATH`, `--nginx PATH` và `--prefix PATH` tương ứng với thông số của Nginx đang chạy. CLI lưu lịch sử và bộ lọc theo instance trong thư mục `.anti-fingerprint` cạnh cấu hình chính.

## Thử Nginx và web app trong một container

Ví dụ này có sẵn CLI và njs. Web app Python nghe tại `127.0.0.1:8000` bên trong container. Nginx nhận request từ máy bạn rồi chuyển tiếp đến web app. Chạy các lệnh ở thư mục gốc của repo, nơi có `pyproject.toml`.

```sh
docker build -f examples/docker/Dockerfile -t anti-fingerprint-demo .
docker run --rm -d --name af-demo -p 127.0.0.1:18080:8080 anti-fingerprint-demo

curl -i http://127.0.0.1:18080/
docker exec af-demo anti-fingerprint preview --site demo.test --tech WordPress,Express
docker exec -it af-demo anti-fingerprint apply --site demo.test --tech WordPress,Express
curl -i http://127.0.0.1:18080/
```

Phản hồi sau khi áp dụng có header `X-Powered-By: Express` và thẻ meta `generator` chứa `WordPress`. Nginx cũng chèn một biến JavaScript. Mở trang tại `http://127.0.0.1:18080/` và nhập `typeof window.wp_username` trong Console của DevTools để thấy kết quả `"object"`.

```sh
docker exec af-demo anti-fingerprint status --site demo.test
docker exec -it af-demo anti-fingerprint rollback --site demo.test
curl -i http://127.0.0.1:18080/
docker stop af-demo
```

Sau khi rollback, gọi lại trang để kiểm tra hai dấu hiệu đã được gỡ. File Nginx và lịch sử chỉnh sửa nằm trong container, nên chúng bị xóa khi container mẫu dừng với `--rm`. Nếu Docker Desktop báo lỗi kết nối daemon trên WSL, mở Docker Desktop và bật WSL Integration cho bản Ubuntu đang dùng.

## Thử với lab Rails

Compose hiện mount cấu hình của container Nginx ở chế độ chỉ đọc. Để thử chỉnh sửa và reload, chạy riêng Rails từ Compose và dùng một instance Nginx có njs trên máy. Ví dụ này dùng port host mặc định `3103` của Rails và mở Nginx ở `127.0.0.1:8180`.

```sh
docker compose -f apps/ruby_rails/compose.yaml up -d --build --wait rails-web
lab_dir="$(mktemp -d)"
mkdir "$lab_dir/logs"
cat > "$lab_dir/nginx.conf" <<'NGINX'
pid logs/nginx.pid;
events {}
http {
    server {
        listen 127.0.0.1:8180;
        server_name rails.test;
        location / {
            proxy_pass http://127.0.0.1:3103;
        }
    }
}
NGINX
```

Nếu njs là module động, thêm `load_module` với đường dẫn module của bản cài vào đầu file vừa tạo. Chạy cùng một binary cho Nginx và CLI.

```sh
nginx -p "$lab_dir" -c "$lab_dir/nginx.conf"
anti-fingerprint --config "$lab_dir/nginx.conf" --prefix "$lab_dir" \
  preview --site rails.test --tech 'a-blog cms,Angular,Express'
anti-fingerprint --config "$lab_dir/nginx.conf" --prefix "$lab_dir" \
  apply --site rails.test --tech 'a-blog cms,Angular,Express'
curl -sS -H 'Host: rails.test' http://127.0.0.1:8180/ -D - -o /tmp/rails-fingerprint.html
anti-fingerprint --config "$lab_dir/nginx.conf" --prefix "$lab_dir" \
  rollback --site rails.test
nginx -p "$lab_dir" -c "$lab_dir/nginx.conf" -s quit
```

## Hành vi và phạm vi đã kiểm tra

- Catalog đi kèm 1.123 hồ sơ của [Wapparalyser tại commit `47c6ac9`](https://github.com/0x48piraj/wapparalyser/tree/47c6ac9b4169f0dfb8945d4c4b27d91ae8b523ed). Dùng seed 42 và cố định bảng hash phiên bản theo CPython 3.10.12 với `PYTHONHASHSEED=0`. Thứ tự công nghệ ảnh hưởng đến việc gộp rule và sinh phiên bản. Một số quan hệ `implies` tham chiếu hồ sơ thiếu trong catalog gốc và có thể báo lỗi khi bật mở rộng.
- Các header được thêm với `add_header`, kể cả `Server`. Phản hồi có thể có cả giá trị hiện tại lẫn giá trị tổng hợp. Hai tên header có dấu hai chấm thừa từ catalog được chuẩn hóa và ghi rõ trong preview. Trường `cookies` trong catalog không tạo cookie. `Set-Cookie` trong danh sách header vẫn được thêm như wrapper gốc. [Tài liệu Nginx](https://nginx.org/en/docs/http/ngx_http_headers_module.html) · [Wrapper gốc](https://github.com/0x48piraj/wapparalyser/blob/47c6ac9b4169f0dfb8945d4c4b27d91ae8b523ed/src/web/wrapper.py)
- Bộ lọc chèn vào HTML UTF-8 theo vị trí của wrapper. Phản hồi dùng charset khác, còn nén khi đến bộ lọc, trả partial content hoặc vượt 5 MiB đi qua với nội dung ban đầu. Các cấu hình proxy thông thường được yêu cầu lấy body chưa nén từ upstream. CSP hiện có quyết định việc chạy script trong trình duyệt.
- Site có bộ lọc njs riêng, chia sẻ location cần chỉnh với site khác, hoặc dùng rewrite, if hay return ở cấp server cần điều chỉnh cấu hình trước khi cài rule HTML. Header và tham số upstream được sao chép khi cần duy trì các directive kế thừa trên phiên bản Nginx hiện tại. Nếu cập nhật directive cấp cha sau khi cài, chạy lại `preview` và `apply` để đồng bộ bản sao.
- Các bài kiểm thử chạy Nginx thật và so HTML, header trùng, cookie với wrapper gốc. Chromium kiểm tra thẻ meta, URL script và biến JavaScript. Engine Wappalyzer 6.12.9 xác nhận nhãn WordPress và Express trên mẫu thử. Bộ kiểm tra trình duyệt của lab Rails cũng chạy qua với `a-blog cms,Angular,Express` trên Rails và Puma chạy trực tiếp. Độ phủ theo catalog là 1.123 hồ sơ, còn kết quả trình duyệt và detector áp dụng cho các bộ mẫu đã kiểm tra.

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Để chạy kiểm tra tích hợp, đặt `TEST_NGINX` thành đường dẫn binary Nginx. Nếu njs là module động, đặt `TEST_NJS_MODULE` thành đường dẫn tuyệt đối tới `ngx_http_js_module.so`. Đặt thêm `TEST_CHROMIUM` cho kiểm tra trình duyệt và `TEST_WAPPALYZER` thành thư mục extension Chromium đã giải nén cho kiểm tra engine với Node.js.
