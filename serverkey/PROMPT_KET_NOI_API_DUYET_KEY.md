# API Duyệt Key Từ Xa (`api_approve.php`) & Prompt Kết Nối

Endpoint chuẩn:
`https://20-10.store/api_approve.php`

---

## 1. Xác thực (Authentication)
Truyền API Key ở **Header** (khuyên dùng) hoặc **Body JSON**:
- Header: `Authorization: Bearer <API_KEY>` hoặc `X-Api-Key: <API_KEY>`
- Có 2 loại API Key tạo trực tiếp trong `admin.php -> Quản Lý Tài Khoản`:
  1. **Seller API Key (`SLK_...`)**: Gắn với từng tài khoản Seller. Khi duyệt sẽ ghi nhận `download_approved_by = "seller:<username>"`, không thấy key của người khác, và nếu Admin khóa tài khoản hoặc bấm **Ban All Key** thì toàn bộ key do Seller này duyệt đều bị khóa.
  2. **Master Admin API Key (`ADM_...`)**: Toàn quyền duyệt, hủy duyệt (`revoke`), và `ban_seller_keys`.

---

## 2. Các Action hỗ trợ

### A. Kiểm tra kết nối (`ping`)
```http
GET https://20-10.store/api_approve.php?action=ping
X-Api-Key: SLK_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```
Response `200`:
```json
{
  "ok": true,
  "code": "OK",
  "message": "Kết nối API Duyệt Key thành công.",
  "actor": "hdungzzz06",
  "role": "seller",
  "actor_tag": "seller:hdungzzz06",
  "approved_count": 5,
  "server_time": "2026-12-21 17:30:00"
}
```

### B. Duyệt Key (`approve` — mặc định khi `POST`)
```http
POST https://20-10.store/api_approve.php
Content-Type: application/json
X-Api-Key: SLK_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

{
  "action": "approve",
  "key": "PHUCVN-30D-ABCD-EF12"
}
```
Response `200`:
```json
{
  "ok": true,
  "already_approved": false,
  "code": "KEY_APPROVED",
  "message": "Đã duyệt thành công Key PHUCVN-30D-ABCD-EF12 (30 Ngày)!",
  "data": {
    "key": "PHUCVN-30D-ABCD-EF12",
    "duration": "30d",
    "duration_label": "30 Ngày",
    "role": "vip",
    "status": "active",
    "max_devices": 1,
    "devices_count": 0,
    "download_approved": true,
    "download_approved_at": "2026-12-21 17:30:12",
    "download_approved_by": "seller:hdungzzz06"
  }
}
```

### C. Kiểm tra trạng thái 1 Key (`status`)
```http
POST https://20-10.store/api_approve.php
Content-Type: application/json
X-Api-Key: SLK_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

{
  "action": "status",
  "key": "PHUCVN-30D-ABCD-EF12"
}
```

### D. Lấy danh sách Key mà chính tài khoản API Key đó đã duyệt (`my_approved`)
```http
GET https://20-10.store/api_approve.php?action=my_approved&q=&limit=50
X-Api-Key: SLK_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

### E. Chỉ dành cho Master Admin API Key (`ADM_...`)
- Hủy duyệt Key: `{ "action": "revoke", "key": "PHUCVN-30D-ABCD-EF12" }`
- Ban tất cả Key của 1 Seller: `{ "action": "ban_seller_keys", "username": "hdungzzz06" }`

---

## 3. Prompt mẫu để copy gửi AI / Dev tích hợp vào Website, App hoặc Bot

```text
Hãy tích hợp tính năng Duyệt Key vào hệ thống/website/bot của tôi bằng cách kết nối trực tiếp tới ServerKey PHUCVN theo thông số API dưới đây (CHỈ dùng để duyệt và kiểm tra key nhập chính xác, không hiển thị key hệ thống của người khác):

1. Base URL:
https://20-10.store/api_approve.php

2. Xác thực (Authentication):
Gửi header HTTP ở mọi request (lưu API Key ở biến môi trường backend, không hardcode lộ ra client JS):
- X-Api-Key: <THAY_API_KEY_CUA_TOI_VAO_DAY>
(hoặc Authorization: Bearer <THAY_API_KEY_CUA_TOI_VAO_DAY>)
- Content-Type: application/json

3. Các endpoint cần nối:
- Kiểm tra kết nối:
  GET https://20-10.store/api_approve.php?action=ping
  -> Trả về: { ok, actor, role, actor_tag, approved_count }

- Duyệt mã Key khách đưa (action mặc định khi POST):
  POST https://20-10.store/api_approve.php
  Body JSON: { "action": "approve", "key": "<MA_KEY>" }
  -> Thành công (HTTP 200, ok: true): lấy message + data { key, duration_label, download_approved, download_approved_at, download_approved_by }.
  -> Lỗi (HTTP 401/403/404/429, ok: false): hiển thị nguyên nhân từ field `message` (KEY_NOT_FOUND, KEY_REVOKED, RATE_LIMITED, UNAUTHORIZED).

- Kiểm tra trạng thái 1 Key:
  POST https://20-10.store/api_approve.php
  Body JSON: { "action": "status", "key": "<MA_KEY>" }

- Lấy danh sách Key do chính tài khoản này đã duyệt (kèm tìm kiếm theo `q`):
  GET https://20-10.store/api_approve.php?action=my_approved&q=<TU_KHOA>&limit=50

Yêu cầu giao diện & luồng:
- Có ô nhập Mã Key + nút "Duyệt Key" gọi backend gửi POST sang `api_approve.php` (action: `approve`).
- Hiện kết quả duyệt rõ ràng (thời hạn, thời gian duyệt, trạng thái).
- Có bảng lịch sử các Key tài khoản này đã duyệt lấy từ `action=my_approved` và ô tìm kiếm nhanh.
```
