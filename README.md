# PAIA Zalo Webhook & Proxy (Go)

Backend cho PAIA, nhận webhook Zalo OA, lưu tin nhắn vào SQLite, cung cấp cho frontend, và proxy tới Zalo OA, Zalo OAuth, Odoo.

## Chạy

```bash
cp .env.example .env   # nếu chưa có .env, rồi điền giá trị
go run ./cmd/server
go test ./...
```

## Endpoint

| Method | Đường dẫn | Mô tả |
| --- | --- | --- |
| `GET` | `/health` | Trạng thái và số tin đã lưu |
| `POST` | `/webhook/zalo` | Nhận event từ Zalo, kiểm tra `X-ZEvent-Signature` |
| `GET` | `/api/zalo/events?since_ts=` | Tin mới hơn `since_ts` (ms), cũ trước, tối đa 1000 |
| `GET` | `/api/zalo/threads?limit=` | Danh sách hội thoại (mặc định 50, tối đa 200) |
| `GET` | `/api/zalo/threads/{user_id}/messages?limit=&before_ts=` | Lịch sử một khách, cũ trước |
| `POST` | `/zalo-proxy` | `{"path","accessToken"}` → `GET` Zalo OpenAPI |
| mọi method | `/zalo-api/{path}` | Proxy tới `openapi.zalo.me` |
| mọi method | `/zalo-oauth/{path}` | Proxy tới `oauth.zaloapp.com` |
| `POST` | `/jsonrpc` | Proxy tới Odoo |

## Bảo mật

- `/api/zalo/*` chứa nội dung chat của khách nên cần header `X-API-Key` khớp `API_KEY`. Nếu `API_KEY` trống, chỉ gọi được trực tiếp từ máy chạy server.
- Nếu `ZALO_OA_SECRET` trống, webhook từ chối mọi request từ ngoài.
- Các proxy không cần API key để tương thích với Flutter hiện tại. Người gọi tự gửi token Zalo hoặc thông tin đăng nhập Odoo. Nếu request tới `/zalo-api` hoặc `/zalo-proxy` có `X-API-Key` đúng mà không kèm token, server dùng token của mình.
- Không commit `.env` và `data/` (chứa tin nhắn khách và token).

## Hoạt động

- Lưu các tin 1-1 `user_send_*` và `oa_send_*`; tin nhóm và event khác được trả 200 rồi bỏ qua.
- Chống trùng theo `msg_id`, vẫn đúng sau khi restart.
- Tên và avatar khách được lấy ở nền, làm mới sau 24 giờ.
- Khi `/zalo-oauth/v4/oa/access_token` refresh thành công cho `ZALO_APP_ID`, cặp token mới được lưu vào database.

## Tự refresh access token

Điền `ZALO_OA_REFRESH_TOKEN`, `ZALO_APP_SECRET` và `ZALO_APP_ID` trong `.env`. Server refresh ngay khi khởi động lần đầu, sau đó mỗi khi token còn dưới 1 giờ, và lưu cặp mới vào database. Không cần sửa `.env` sau mỗi lần refresh.

- Mỗi refresh token chỉ dùng được một lần, nên **không để PAIA hay phần mềm khác refresh cùng lúc**.
- Nếu log báo `OA token refresh failed` do refresh token không hợp lệ, lấy refresh token mới, thay trong `.env` rồi restart.
- Xóa `data/` cũng xóa refresh token mới nhất; khi đó phải lấy lại.
