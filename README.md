# BÀI TẬP 10 (GIỮA KỲ) – SECURE GROUP MULTICAST & ABAC POLICY SIMULATOR

## 1. Thông tin chung

| Mục | Thông tin |
|---|---|
| Trường | Học viện Công nghệ Bưu chính Viễn thông – Phân viện Thành phố Hồ Chí Minh |
| Khoa | Công nghệ Thông tin 2 |
| Học phần | INT1405 – Hệ thống Phân tán (Nhóm 2) |
| Giảng viên hướng dẫn | Lê Hà Thanh |
| Họ và tên | Trần Ngọc Tiến |
| Mã sinh viên | N23DCCN062 |
| Lớp | D23CQCNPM01-N |
| Email trường | n23dccn062@student.ptithcm.edu.vn |

- **[Báo cáo Thiết kế Kiến trúc 2 trang (PDF)](Design_Report_Lab10.pdf)**
- **[Bài làm câu hỏi cuối Lecture 10 (PDF)](Cau_hoi_lecture10.pdf)**

## 2. Mô tả bài tập

### Đề bài gốc

> Lecture 10, slide 36–40, *Practical Lab Overview: Secure Group Multicast & Access Control Simulator* (*Group 2 – Midterm Exam Labs*)
>
> Architecture & Core Technical Task:
> Key Controller managing LKH binary tree across 8 multicast clients (`O(log N)` Join/Leave), AES-256-GCM, and ABAC engine.
>
> Key System Requirements:
> 1. Implement LKH Binary Key Tree for dynamic group rekeying (`Join`/`Leave`).
> 2. Encrypt multicast payloads using **AES-256-GCM** with root group key.
> 3. Implement **ABAC Policy Engine** verifying Subject, Action, and Time attributes (`ALLOW IF Client.Role == 'Publisher' AND Time >= 08:00 AND Time <= 18:00`).
> 4. Log console traces showing `O(log N)` rekey message exchanges and verify both Forward Secrecy and Backward Secrecy.

### Diễn giải và mục tiêu

Bài tập giữa kỳ này xây dựng hệ thống truyền thông nhóm bảo mật qua TCP socket gồm 1 máy chủ điều khiển khóa (`LKHKeyServer`) và **8 nút thành viên (`CLIENT_0..CLIENT_7`)**:

- **Cây khóa nhị phân LKH (`N = 8, h = 3`):** Mỗi thành viên giữ đúng `h + 1 = 4` khóa (khóa lá cá nhân + các KEK trên đường dẫn + khóa gốc `K_0`). Khi gia nhập hoặc rời nhóm chỉ cần cập nhật `O(log N)` khóa tổ tiên.
- **AES-256-GCM (NIST FIPS-197 & SP 800-38D):** Thuần Python, không phụ thuộc thư viện ngoài; bảo vệ đồng thời tính bí mật và tính toàn vẹn bằng thẻ xác thực GHASH 128-bit kèm `AAD`.
- **ABAC Policy Engine:** Đánh giá động các thuộc tính `Role`, `Action`, `Time` với mặc định `DEFAULT_DENY` trước khi gửi bản tin multicast.

## 3. Cơ sở lý thuyết

| Khái niệm | Vai trò trong bài |
|---|---|
| Logical Key Hierarchy (LKH) | Cây khóa nhị phân `h = log2(N)`, giảm chi phí thay khóa khi thành viên rời nhóm từ `O(N)` (`N - 1`) xuống `O(log N)` (`d * log_d(N)`). |
| Forward Secrecy (Join) | Khi thành viên mới vào, thay mới toàn bộ `h` khóa tổ tiên để thành viên mới không giải mã được tin cũ. |
| Backward Secrecy (Leave) | Khi thành viên rời đi, thay mới đường dẫn lên gốc bằng khóa của các nút con còn sống để nút rời không giải mã được tin mới. |
| AES-256-GCM (SP 800-38D) | Mã hóa AEAD với nonce 96-bit, bộ đếm GCTR và thẻ GHASH 128-bit kiểm tra qua `hmac.compare_digest`. |
| ABAC (Fail-Safe Defaults) | Kiểm tra thuộc tính chủ thể, hành động và thời gian trước khi cấp phép phát multicast; mặc định từ chối. |

Trong bảng trên, cột khái niệm giữ cách ghi Join/Leave của rubric. Để đọc trace, xét thời điểm gửi tin: **người mới vào không đọc được tin trước khi vào. Người đã rời không đọc được tin gửi sau khi rời**. RFC 4046 gọi hai thuộc tính này lần lượt là *backward access control* và *forward access control*. [RFC 4046, mục 5.6](https://www.rfc-editor.org/rfc/rfc4046.html#section-5.6)

## 4. Thiết kế kiến trúc hệ thống

### Sơ đồ cây khóa nhị phân LKH (`N = 8, h = 3`) khi `CLIENT_7` rời nhóm

```mermaid
flowchart TD
    K0["K_0 (Root - thay mới)"] --> K1["K_1 (dùng mã hóa K_0)"]
    K0 --> K2["K_2 (thay mới)"]
    K1 --> K3["K_3"]
    K1 --> K4["K_4"]
    K2 --> K5["K_5 (dùng mã hóa K_2)"]
    K2 --> K6["K_6 (thay mới)"]
    K3 --> C0["C0 (K_7)"]
    K3 --> C1["C1 (K_8)"]
    K4 --> C2["C2 (K_9)"]
    K4 --> C3["C3 (K_10)"]
    K5 --> C4["C4 (K_11)"]
    K5 --> C5["C5 (K_12)"]
    K6 --> C6["C6 (dùng mã hóa K_6)"]
    K6 -.-> C7["C7 (rời - thu hồi)"]
```

### Luồng kiểm duyệt ABAC và phát multicast AES-256-GCM

```mermaid
sequenceDiagram
    participant P as Sender (CLIENT_0)
    participant S as LKHKeyServer + ABAC
    participant G as Active Clients (TCP)
    participant R as Revoked (CLIENT_7)
    P->>S: Yêu cầu đã mã hóa (Multicast, Payload)
    S->>S: Xác thực client, tra vai trò và giờ controller
    S->>S: ABACPolicyEngine.evaluate() -> ALLOW/DENY
    S->>S: Encrypt with AES-256-GCM (K_0, Nonce, AAD)
    S->>G: Push MULTICAST packet
    G-->>S: Decrypted OK (GCM Tag verified)
    Note over R: Kiểm tra bản tin mới với khóa cũ trả GCM_TAG_MISMATCH
```

| Thành phần | Mã nguồn | Trách nhiệm |
|---|---|---|
| AES-256-GCM | `aes_gcm.py` (`AES256Encryptor`, `seal_gcm`, `open_gcm`) | Mã khối AES-256 FIPS-197 + GHASH GF(2^128), xác thực tag thời gian hằng. |
| Cây khóa LKH | `lkh_tree.py` (`LKHKeyTree`) | Quản lý mảng heap `K_0..K_14`, sinh khối rekey `JOIN` (`h = 3`) và `LEAVE` (từ dưới lên, biên `d * h = 6`). |
| Bộ chính sách ABAC | `abac_engine.py` (`ABACPolicyEngine`, `PolicyRule`) | Kiểm tra `Role`, `Action`, `Time` (`08:00..18:00`), mặc định `DEFAULT_DENY`. |
| Máy chủ & Client TCP | `key_server.py`, `rpc_transport.py` | Khởi chạy `LKHKeyServer` và 8 nút `GroupClientNode` giao tiếp TCP khung 4 byte + JSON. |
| Demo & Kiểm thử | `demo.py`, `test_lab10.py` | Tái hiện Forward/Backward Secrecy, ABAC, bảng chi phí tới `N = 1024` và 13 kiểm thử. |

## 5. Thiết kế giao thức Rekey, AES-256-GCM và ABAC

- **JOIN (Forward Secrecy):** Khi `CLIENT_3` vào slot 3, máy chủ thay mới đúng `h = 3` khóa tổ tiên (`K_4, K_1, K_0`), mã hóa mỗi khóa mới bằng khóa **cũ** của cùng nút (`3` khối rekey AES-256-GCM) gửi cho các thành viên cũ, sau đó cấp tập `4` khóa mới cho `CLIENT_3`.
- **LEAVE (Backward Secrecy):** Khi `CLIENT_7` rời slot 7, máy chủ thu hồi khóa lá `K_14`, thay mới `K_6, K_2, K_0` theo thứ tự từ dưới lên và mã hóa mỗi khóa mới bằng khóa của các nút con **còn hoạt động** (`5` khối mã hóa thực tế; theo công thức biên trên slide 34 là `d * h = 2 * 3 = 6` khối vì không gửi cho lá vừa rời).
- **ABAC Policy:** `ALLOW IF Client.Role == 'Publisher' AND Action == 'Multicast' AND 08:00 <= Time <= 18:00`. Mọi yêu cầu không khớp quy tắc đều bị từ chối (`DEFAULT_DENY`).

Controller đăng ký trước ID, vai trò, địa chỉ TCP và khóa quản lý riêng của từng client trong bước khởi tạo cục bộ. Yêu cầu gửi tới controller và gói cấp tập khóa lá–gốc cho client dùng AES-GCM với khóa quản lý của client. Khóa này tách biệt với bốn khóa LKH. Controller tra vai trò đã đăng ký, kiểm tra tư cách thành viên và lấy giờ theo phút tại máy chủ. Demo truyền một đồng hồ mô phỏng vào controller để có thể lặp lại cùng lịch thử ở bất kỳ thời điểm nào.

Mỗi lần đổi thành viên, controller hoàn tất gửi cập nhật trước khi xử lý bản tin tiếp theo. Kết quả JOIN/LEAVE có trường `unconfirmed` liệt kê client chưa xác nhận cập nhật gốc. Trường `ok` cho biết thay đổi thành viên đã được ghi vào cây. Kết quả MULTICAST có `delivered_to` liệt kê những client đã xác nhận giải mã.

Cây duy trì số lá đang hoạt động dưới mỗi nút. Khi JOIN tự chọn slot, controller đi xuống tối đa `h` tầng. Khi LEAVE, nó kiểm tra trực tiếp số lá còn hoạt động ở mỗi nhánh con. Chi phí `O(log N)` trong rubric là số khối khóa cần tạo. Demo chuyển cùng danh sách khối qua từng kết nối TCP, nên số lượt chuyển tới các client vẫn tăng theo số thành viên.

Phân tích đầy đủ đường cong chi phí `O(log N)` vs `O(N)`, danh mục kiểm chứng và so sánh với OFT / Iolus / TGDH nằm trong **[Design_Report_Lab10.pdf](Design_Report_Lab10.pdf)**.

## 6. Công nghệ sử dụng

- **Python 3.10+ (thư viện chuẩn):** `socket`, `socketserver`, `threading`, `secrets`, `hmac`, `hashlib`, `base64`, `json`, `struct`, `math`, `unittest`.
- **Mật mã học:** AES-256-GCM thuần Python (đã kiểm chứng vector chuẩn NIST FIPS-197 C.3 và SP 800-38D Test Cases 13 & 14).
- **GitHub Actions:** Kiểm thử bằng Python 3.11 trên Ubuntu qua `.github/workflows/macos.yml`.

## 7. Cấu trúc thư mục

```text
INT1405-Lab10/
├── aes_gcm.py                    # AES-256-GCM thuần Python (FIPS-197 & SP 800-38D)
├── rpc_transport.py              # Khung TCP 4 byte + JSON và ThreadingRPCServer
├── abac_engine.py                # ABAC Policy Engine (Role, Action, Time, DEFAULT_DENY)
├── lkh_tree.py                   # Cây khóa nhị phân LKH (Join/Leave O(log N))
├── key_server.py                 # LKHKeyServer và GroupClientNode (TCP socket)
├── demo.py                       # 6 kịch bản demo trên 8 nút + thống kê N=8..1024
├── test_lab10.py                 # 13 kiểm thử (NIST vectors, Forward/Backward, ABAC)
├── results/
│   ├── demo_trace.txt            # Log thực thi đầy đủ của demo.py
│   ├── unit_tests.txt            # Log chạy 13 kiểm thử tự động
│   └── lkh_scaling.json          # Số liệu so sánh LKH với Flat Group Key
├── screenshots/                  # 6 ảnh chụp màn hình terminal nền đen chữ trắng
├── Design_Report_Lab10.pdf       # Báo cáo thiết kế kiến trúc 2 trang (A4, trắng đen)
├── Cau_hoi_lecture10.pdf         # Bài làm câu hỏi cuối Lecture 10
├── .github/workflows/macos.yml
└── README.md
```

## 8. Hướng dẫn cài đặt

Cài đặt [Python 3.10 trở lên](https://www.python.org/downloads/). Chương trình chạy hoàn toàn bằng thư viện chuẩn Python, không cần cài thêm gói ngoài.

```sh
git clone https://github.com/n23dccn062-ngoctien/INT1405-Lab10.git
cd INT1405-Lab10
```

## 9. Hướng dẫn chạy chương trình

| Mục đích | Windows | macOS và Linux |
|---|---|---|
| Chạy mô phỏng 8 nút multicast & ABAC | `py demo.py` | `python3 demo.py` |
| Chạy 13 kiểm thử bảo mật tự động | `py -m unittest -v` | `python3 -m unittest -v` |

Mỗi lần chạy `demo.py` sẽ cập nhật lại [results/demo_trace.txt](results/demo_trace.txt) và [results/lkh_scaling.json](results/lkh_scaling.json).

## 10. Kết quả thực nghiệm

### Kịch bản 1. Khởi tạo cây LKH (`N = 8, h = 3`) và Forward Secrecy khi `CLIENT_3` gia nhập

Bản tin #1 đến 7 thành viên dưới khóa gốc phiên bản 1. Khi `CLIENT_3` vào slot 3, controller thay ba khóa `K_4, K_1, K_0`. Client mới nhận bốn khóa LKH và đọc được bản tin tiếp theo. Khi dùng khóa mới để mở lại bản tin #1, client nhận `GCM_TAG_MISMATCH`. Dấu vân tay khóa được tạo lại ở mỗi lần chạy. [Nhật ký demo](results/demo_trace.txt)

![LKH Join và kiểm chứng Forward Secrecy](screenshots/01_lkh_join_forward.png)

### Kịch bản 2 & 3. Kiểm duyệt ABAC và Backward Secrecy khi `CLIENT_7` rời nhóm

- ABAC cho phép `CLIENT_0 (Publisher, 10:30)` gửi tới đủ `8/8` thành viên, nhưng từ chối `CLIENT_2 (Subscriber, 10:30)` và `CLIENT_0 (Publisher, 21:15)`.
- Khi `CLIENT_7` rời nhóm, máy chủ thay mới `K_6, K_2, K_0` lên phiên bản gốc 3 bằng `5` khối rekey thực tế (biên trên `d * h = 6`). Bản tin #3 gửi tới `7/7` thành viên còn lại; `CLIENT_7` dùng khóa cũ thử giải mã bị chặn với `GCM_TAG_MISMATCH`.

![Chính sách ABAC và kiểm chứng Backward Secrecy](screenshots/02_abac_and_leave.png)

### Kịch bản 4. Chi phí thay khóa LKH so với Flat Group Key (`N = 8..1024`)

Tại `N = 1024`, chi phí logic khi một thành viên rời nhóm giảm từ `1.023` thông điệp unicast xuống mức biên trên `20` khối khóa mã hóa (`98.04%`), khớp với bài tính trong [Cau_hoi_lecture10.pdf](Cau_hoi_lecture10.pdf).

![Thống kê chi phí LKH so với Flat Group Key](screenshots/03_lkh_scaling.png)

### Kịch bản 5. Kiểm tra phút mở và đóng quyền gửi

Sau khi `CLIENT_7` rời, nhóm còn 7 thành viên. Demo đếm số bản tin mới trong hộp nhận của từng client trước và sau mỗi yêu cầu.

| Giờ controller | 07:59 | 08:00 | 18:00 | 18:01 |
|---|---:|---:|---:|---:|
| Số lượt nhận mới | 0 | 7 | 7 | 0 |

![Kết quả ABAC tại bốn mốc giờ](screenshots/05_abac_clock.png)

### Kịch bản 6. Gia nhập lại và đọc bản tin tiếng Việt

`CLIENT_7` yêu cầu vào lại mà không chỉ định slot. Controller chọn lại slot 7, sinh ba khối rekey và tăng phiên bản gốc từ 3 lên 4. Sau đó Publisher phát một thông báo tiếng Việt. Demo so sánh nội dung đã giải mã với chuỗi gốc ở từng client, kết quả khớp cả 8/8.

![Tái gia nhập và kiểm tra nội dung sau giải mã](screenshots/06_rejoin_unicode.png)

### Kết quả unittest

![Kết quả 13 kiểm thử bảo mật](screenshots/04_unit_tests.png)

## 11. Kiểm thử và xử lý ngoại lệ

Bộ [13 kiểm thử](test_lab10.py) bao gồm kiểm tra vector AES-GCM, trạng thái cây và luồng TCP đầu cuối. [Nhật ký unittest](results/unit_tests.txt) · [Workflow Ubuntu](.github/workflows/macos.yml)

| Mã | Nội dung kiểm thử | Mong đợi | Trạng thái |
|---|---|---|---|
| TC01 | Vector chuẩn NIST AES-256 & GCM | Khớp từng byte FIPS-197 C.3 và GCM Test Cases 13 & 14 | Đạt |
| TC02 | Sửa đổi bản mã & sai AAD | Ném `GCMAuthError` khi lật bit ciphertext, tag hoặc đổi AAD | Đạt |
| TC03 | Cấu trúc cây nhị phân LKH | `N = 8`, `h = 3`, mỗi thành viên giữ đúng `4` khóa | Đạt |
| TC04 | Forward Secrecy khi Join | `CLIENT_3` kích hoạt `3` khối rekey; không đọc được tin cũ (`GCM_TAG_MISMATCH`) | Đạt |
| TC05 | Backward Secrecy khi Leave | `CLIENT_7` kích hoạt `5` khối rekey (biên `6`); không đọc được tin mới | Đạt |
| TC06 | TCP socket đủ 8 thành viên | Cả `CLIENT_0..CLIENT_7` cùng nhận rekey và giải mã đúng cùng `K_0` | Đạt |
| TC07 | Biên chính sách ABAC | `08:00`/`18:00` ALLOW; `07:59`/`18:01`, `Subscriber`, action lạ DENY | Đạt |
| TC08 | Bảo mật khối Rekey | Mọi khóa cũ của `CLIENT_7` đều thất bại khi giải mã mọi khối rekey | Đạt |
| TC09 | Độ phức tạp tại `N = 1024` | `h = 10`, `11` khóa/nút, `1.023` vs `20` (giảm `98.04%`) | Đạt |
| TC10 | Cây thưa, cây rỗng và tự chọn slot | LEAVE tạo 1 hoặc 0 khối tùy số nhánh còn người. JOIN lấp đủ 8 slot theo thứ tự | Đạt |
| TC11 | Slot ngoài phạm vi | Giữ nguyên danh sách thành viên và phiên bản gốc | Đạt |
| TC12 | ABAC đầu cuối và Publisher tái gia nhập | Giờ biên cho kết quả đúng ở hộp nhận. Publisher đã rời chỉ gửi được sau khi vào lại | Đạt |
| TC13 | Một client mất khóa trong RAM | Client đó có tên trong `unconfirmed`. Bảy client còn lại xác nhận nhận bản tin | Đạt |

## 12. Kết luận

Với tám client, JOIN tạo ba khối đổi khóa. Khi một client rời nhóm đầy, LEAVE tạo năm khối. Thành viên hợp lệ nhận và giải mã bằng phiên bản khóa gốc mới. ABAC chặn bản tin ngoài giờ trước khi gửi đến hộp nhận.

Demo chạy một controller và tám listener TCP trên localhost, trong cùng một tiến trình Python. Bảng tới 1.024 thành viên là phép tính số khối, còn kết quả giao nhận đo trên tám client. Các khóa nằm trong RAM và demo giả định bước đăng ký ban đầu đáng tin cậy. Khi một client bỏ lỡ cập nhật, controller ghi nhận việc thiếu xác nhận. Mô hình chưa tự đồng bộ lại client đó. [Báo cáo thiết kế](Design_Report_Lab10.pdf)
