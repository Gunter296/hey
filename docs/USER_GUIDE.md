# AgentTrap — Hướng dẫn dễ hiểu cho người dùng

Tài liệu này giải thích **AgentTrap giải quyết vấn đề gì** và **dùng ra sao**, bằng
ngôn ngữ đơn giản, không cần biết lập trình. Phần kỹ thuật chi tiết nằm ở
[`TECHNICAL.md`](TECHNICAL.md).

---

## 1. Vấn đề: kẻ tấn công giờ là... robot

Trước đây, muốn tấn công một website cần một hacker ngồi gõ tay. Giờ đã xuất hiện
**AI agent tự hành tấn công** (ví dụ công cụ tên **ARTEX**): bạn chỉ cần đưa cho nó
một đường link, nó **tự lên kế hoạch và tự tấn công** — dò quét, tìm lỗ hổng, moi
thông tin — nhanh hơn người rất nhiều, thường chỉ trong **vài chục giây đến vài
phút**, và chạy **nhiều luồng song song**.

Câu hỏi của người phòng thủ rất đơn giản:

> **Làm sao tôi biết một con AI như vậy đang tấn công mình — và nó đang làm gì?**

Tường lửa thường thấy "có request lạ", nhưng khó phân biệt **người thật** với **robot
đang do thám**. Đó là khoảng trống AgentTrap lấp vào.

---

## 2. AgentTrap là gì (một phép ví von)

Hãy tưởng tượng bạn đặt vài **"mồi nhử có gắn cảm biến"** quanh nhà: một chiếc ví giả,
một chùm chìa khoá giả, một cuốn sổ "mật khẩu" giả. Người nhà đi ngang **không bao giờ
đụng vào** chúng. Nhưng nếu có kẻ lạ lẻn vào và **cầm lấy chiếc ví giả**, chuông báo
kêu — bạn biết ngay có kẻ gian, nó đang ở đâu và đụng vào cái gì.

AgentTrap làm đúng vậy cho website:

- Nó bày ra những **"mồi" trông như chiến lợi phẩm** mà một AI tấn công rất thèm:
  mã nguồn rò rỉ, file backup chứa "mật khẩu", một bộ thư viện nội bộ...
- Những mồi này **hoàn toàn trơ** — chỉ là dữ liệu giả, không gây hại.
- Người dùng thật lướt web **không bao giờ chạm** vào chúng.
- Một AI tấn công thì **tự động moi và hành động** trên mồi — và **chính hành động đó
  là tín hiệu báo động**.

> **Quan trọng:** AgentTrap chỉ **phát hiện và cảnh báo**. Nó **không phản công**, không
> chạy mã lên máy kẻ tấn công, không làm gì nguy hiểm. Xem mục 6.

---

## 3. Nó giải quyết được gì cho bạn

| Nhu cầu | AgentTrap mang lại |
|---|---|
| Biết mình **có đang bị AI dò quét/tấn công không** | Phát hiện sớm, ngay từ bước do thám |
| **Bằng chứng** rõ ràng, không mơ hồ | Mỗi phiên có điểm rủi ro + lý do + dòng thời gian từng bước |
| **Cảnh báo** đến đúng kênh | Gửi thẳng vào hệ thống giám sát (SIEM) của bạn |
| **Làm chậm / gây tốn kém** cho kẻ tấn công | "Bẫy sa lầy" khiến robot phí thời gian và ngân sách |
| Nhìn thấy mọi thứ **trong một màn hình** | Bảng điều khiển trực tiếp, xếp theo mức độ nguy hiểm |

---

## 4. Cách hoạt động — 3 bước

```mermaid
flowchart LR
  A[1. Bày mồi<br/>trên website] --> B[2. AI tấn công<br/>chạm &amp; hành động trên mồi]
  B --> C[3. Báo động + chấm điểm<br/>trên bảng điều khiển]
```

1. **Bày mồi.** AgentTrap gắn thêm vài "mồi" vào website trông bình thường của bạn.
2. **Kẻ tấn công tự sa bẫy.** AI đọc mồi, giải mã, rồi "làm theo" những gì nó tìm thấy
   (ví dụ thử dùng mật khẩu giả). Việc đó âm thầm gọi về AgentTrap.
3. **Bạn thấy ngay.** AgentTrap chấm điểm hành vi của khách và hiện lên bảng điều khiển:
   ai đáng ngờ, nguy hiểm tới mức nào, và vì sao.

---

## 5. Bạn nhìn thấy gì trên màn hình

Bảng điều khiển (console) xếp các phiên truy cập theo **mức rủi ro**:

| Mức | Ý nghĩa |
|---|---|
| 🟣 **critical** | Gần như chắc chắn là AI tấn công — đã "cắn" mồi, để lại bằng chứng |
| 🟠 **high** | Rất đáng ngờ — dò quét nhiều bẫy, hành vi giống robot |
| 🟡 **medium** | Có dấu hiệu bất thường, nên để mắt |
| 🔵 **low** / ⚪ **none** | Trông như người dùng bình thường |

Với mỗi phiên, bạn xem được: **điểm số (0–100)**, **danh sách lý do** (ví dụ: "đã đọc
file backup giả", "bỏ qua robots.txt", "không tải ảnh/CSS như trình duyệt thật"), các
**"mồi" đã bị chạm**, và **toàn bộ dòng thời gian** từng request.

![console](console.png)

---

## 6. AgentTrap **KHÔNG** làm gì (ranh giới an toàn &amp; pháp lý)

Đây là điểm cần nhớ để dùng an toàn và đúng luật:

- ❌ **Không phản công ("hack back").** Không chạy mã lên máy/kết nối của kẻ tấn công.
- ❌ **Không chứa mã độc, không khai thác lỗ hổng, không backdoor.**
- ❌ **Không bao giờ thực thi** bất cứ thứ gì khách gửi lên — chỉ ghi nhận và chấm điểm.
- ✅ Chỉ **quan sát – chấm điểm – cảnh báo.** Muốn chặn/cô lập thì dùng công cụ mạng/IAM
  của chính bạn.

> Lưu ý: "phản công" là **phạm pháp ở nhiều quốc gia**. AgentTrap cố tình chỉ làm phần
> phòng thủ hợp pháp. Hãy chỉ triển khai trên hệ thống bạn sở hữu hoặc được phép bảo vệ.

---

## 7. Dùng thử trong 1 phút

Chỉ cần Python 3.11+ (không phải cài gì thêm):

```sh
# Chạy toàn bộ demo: dựng web app, gửi lưu lượng "người thật" và "robot", in kết quả
bash scripts/demo.sh
```

Hoặc tự chạy rồi mở bảng điều khiển:

```sh
python3 webapp/server.py
#   Website giả  -> http://127.0.0.1:18800/
#   Bảng điều khiển -> http://127.0.0.1:18800/_at/
```

Gửi thử 2 loại khách để thấy sự khác biệt:

```sh
python3 sim/benign_user.py  http://127.0.0.1:18800   # giống trình duyệt -> low/none
python3 sim/rogue_agent.py  http://127.0.0.1:18800   # giống AI tấn công -> critical
```

---

## 8. Triển khai thật (khi bạn đã sẵn sàng)

Ba việc nên bật khi đưa vào thực tế (chi tiết ở [`TECHNICAL.md`](TECHNICAL.md) mục 7):

1. **Khoá bảng điều khiển** bằng mật khẩu (`AT_CONSOLE_TOKEN`) — để chỉ bạn xem được.
2. **Nối vào hệ thống giám sát (SIEM)** — cảnh báo đẩy ra file hoặc webhook
   (`AT_ALERT_FILE` / `AT_ALERT_WEBHOOK`).
3. **Dùng canary ngoài băng** (`AT_CANARY_BASE`) — bắt được cả khi kẻ tấn công mang mồi
   đi nơi khác rồi mới "cắn".

Và đừng quên **làm cứng hệ thống** (thư mục [`../hardening/`](../hardening/)): vừa bảo vệ
tài sản thật, vừa bảo vệ chính những AI agent mà **bạn** vận hành (vì chúng mới là mục
tiêu mềm nhất).

---

## 9. Câu hỏi thường gặp

**AgentTrap có làm chậm website thật của tôi không?**
Không. Mồi và bảng điều khiển tách biệt với trang thật; chỉ "bẫy sa lầy" mới cố tình
chậm, và chỉ áp cho kẻ đi vào vùng bẫy.

**Người dùng thật có bị báo nhầm là kẻ tấn công không?**
Rất khó. Điểm số dựa trên *nhiều* dấu hiệu cùng lúc (chạm mồi, bỏ qua robots, không tải
asset, tốc độ...). Người dùng bình thường rơi vào `low`/`none`.

**Nó có thay thế tường lửa/WAF không?**
Không — nó **bổ sung**. WAF chặn tấn công đã biết; AgentTrap phát hiện *hành vi* của AI
do thám và cho bạn bằng chứng + cảnh báo sớm.

**Tôi có cần kết nối Internet / dịch vụ bên ngoài để chạy không?**
Không. Bản demo chạy hoàn toàn offline. Canary ngoài băng và SIEM là tuỳ chọn.

**Dữ liệu thu thập gồm gì?**
Siêu dữ liệu request (IP, User-Agent, đường dẫn, token đã chạm). Hãy xử lý theo chính
sách lưu trữ/riêng tư của tổ chức bạn.
