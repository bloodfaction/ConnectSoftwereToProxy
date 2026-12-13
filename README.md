# c2p — Connect Software To Proxy

«c2p» یک ابزار خط‌فرمان و داشبورد کوچک است که **فقط ترافیک یک برنامه مشخص** را از طریق یک پروکسی می‌فرستد؛ نه کل سیستم را. کافی است نام برنامه (یا PID) را بدهی، پروکسی را تنظیم کنی و اتصال را شروع کنی.

مثال:

```text
برنامه‌ای که می‌خواهی «فقط خودش» از پروکسی رد شود:  chrome.exe
پروکسی بالادستی:                                    socks5://127.0.0.1:1080
نتیجه:                                             فقط سوکت‌های chrome.exe → 127.0.0.1:10809
                                                    → پروکسی → اینترنت
```

## چطور کار می‌کند

۱. **پیدا کردن برنامه** — با نام یا مسیر، PID(ها) آن را پیدا می‌کند:
   - Linux: خواندن `/proc`
   - Windows: `tasklist` و در صورت نیاز پرس‌وجوی CIM برای مسیر اجرایی
   - macOS: `ps`

۲. **رله محلی** — یک سرور TCP روی `127.0.0.1` (پیش‌فرض `10809`) راه می‌افتد که:
   - پروتکل‌های پروکسی را می‌فهمد: HTTP `CONNECT` و SOCKS5 (با یا بدون نام کاربری/رمز)
   - ترافیک شفاف را بی‌دردسر به سمت مقصد اصلی می‌فرستد (TLS، SSH، پروتکل‌های سفارشی)
   - درخواست‌های HTTP را هم می‌پذیرد

۳. **بازنویسی مسیر** — سیستم‌عامل ترافیک آن PID را به رله می‌فرستد:
   - **Linux**: قاعده `iptables` با `-m owner --pid-owner <PID> -j REDIRECT`. همان‌طور که اتصال به رله می‌رسد، مقصد اصلی با `SO_ORIGINAL_DST` برمی‌گردد و رله آن را به پروکسی می‌دهد.
   - **Windows**: با `WinDivert` بسته‌های خروجی همان PID را رهگیری و مقصد IPv4/IPv6 را به `127.0.0.1`/`::1` بازنویسی می‌کند؛ اتصال روی همان پورت رله باز می‌شود و مقصد اصلی از جدولِ داخلی WinDivert بازیابی می‌شود.
   - **macOS**: `pf` نمی‌تواند بر اساس PID فیلتر کند؛ به‌جای آن حالت «اجرا» (`c2p run`) با متغیرهای محیطی پروکسی کار می‌کند (برنامه‌هایی که `http_proxy`/`ALL_PROXY` را رعایت می‌کنند).

۴. **اتصال بالادستی** — هر اتصال رله با پروکسی شما باز می‌شود: HTTP CONNECT (با TLS اختیاری) یا SOCKS5 (شامل احراز هویت).

## شروع سریع

```bash
# داشبورد وب (فقط روی 127.0.0.1)
python3 -m c2p serve

# یا نصب به‌عنوان ابزار خط‌فرمان
pip install .
c2p serve
```

داشبورد در `http://127.0.0.1:8765` باز می‌شود. در آن می‌توانی:

- نام برنامه را وارد کنی و لیست PIDها را ببینی
- نوع پروکسی (HTTP CONNECT یا SOCKS5)، آدرس، پورت و اعتبارنامه‌ها را تنظیم کنی
- قبل از اتصال، پروکسی را تست کنی
- اتصال را روشن/خاموش کنی و لاگ زنده را ببینی

### مثال خط‌فرمان

```bash
# پیدا کردن برنامه
c2p find chrome.exe
# پیدا کردن با مسیر کامل
c2p find /usr/bin/firefox

# اتصال با پروکسی SOCKS5
c2p start --name chrome.exe --proxy socks5://127.0.0.1:1080

# اتصال با پروکسی HTTP و احراز هویت
c2p start --pid 4242 --proxy http://user:password@127.0.0.1:8080

# اتصال، اما QUIC/UDP را هم مسدود کن تا برنامه به TCP برگردد
c2p start --name firefox --proxy http://127.0.0.1:8080 --no-quic

# وضعیت و قطع اتصال
c2p status
c2p stop

# اجرای برنامه از طریق پروکسی (به‌جای «پیدا کردن» یک برنامه در حال اجرا)
c2p run --proxy socks5://127.0.0.1:1080 -- /usr/bin/curl https://example.com
```

در Linux معمولاً دسترسی root برای `iptables` لازم است؛ در Windows اتصال مدیر و نصب WinDivert لازم است. اگر اجازه یا ابزار لازم نباشد، برنامه با پیام روشن می‌خندد و چیزی را نیمه‌کاری نمی‌کند.

## محدودیت‌ها (مهم)

- **فقط TCP.** برنامه‌هایی که پردازه‌های فرزند می‌سازند (مثلاً مرورگرها) فقط برای PIDهایی که را وارد می‌کنی هدایت می‌شوند؛ اگر برنامه بعداً راه افتاد، با `--wait` دوباره وصل کن یا PID(های) جدید را اضافه کن. ترافیک UDP (DNS، QUIC/HTTP3، بازی‌ها) از این مسیر رد نمی‌شود. گزینه `--no-quic` در Linux و Windows بسته‌های UDP به پورت ۴۴۳ را for that PID می‌اندازد تا برنامه به HTTP/1.1 یا HTTP/2 روی TCP برگردد.
- **DNS قبل از اتصال انجام می‌شود.** برنامه نام مقصد را با ریزالور سیستم حل می‌کند؛ رله مقصد نهایی (IP) را می‌بیند. اگر پروکسی SOCKS5 باشد و خودِ برنامه از SOCKS5 استفاده کند، نام می‌تواند به‌صورت ریموت حل شود؛ در حالت شفاف معمولاً IP عبور می‌کند. برای پرهیز کامل از نشتی DNS، از برنامه‌هایی استفاده کن که DoH/DoT دارند یا DNS سیستم را هم از طریق پروکسی بفرست (خودِ c2p کوئری DNS را تونل نمی‌کند).
- **macOS** برای هدایت واقعاً per-process به APIهای مالک (NetworkExtension) نیاز دارد؛ `c2p run` و متغیرهای محیطی راه‌حل عملی‌اند، اما فقط برای برنامه‌هایی کار می‌کنند که پروکسی را رعایت می‌کنند.
- **Windows** به WinDivert ۱.۳+ (با پشتیبانی از `pid=`) و دسترسی مدیر نیاز دارد. بدون آن، اتصال انجام نمی‌شود.
- **IPv6** در Linux به `ip6tables` و در Windows به شنونده روی `::1` نیاز دارد؛ اگر محیط IPv6 نداشته باشی، فقط IPv4 هدایت می‌شود.

## امنیت

- رله فقط روی `127.0.0.1` (و `::1`) گوش می‌دهد؛ هرگز پورتش را در شبکه افشا نکن.
- رمز پروکسی در حافظه می‌ماند و در لاگ رمزنگاری‌شده نمایش داده نمی‌شود.
- اگر پروکسی از نوع HTTP CONNECT با `https://` باشد، اتصال به خودِ پروکسی هم TLS می‌شود.
- این ابزار برای مسیریابی ترافیک مجاز طراحی شده است؛ رعایت قوانین و سیاست‌های شبکه‌ای اجباری است.

## ساختار پروژه

```text
c2p/
├── cli.py              # رابط خط‌فرمان
├── engine.py           # هماهنگ‌کنندهٔ پیدا کردن PID، رله و قواعد
├── processes.py        # جستجوی برنامه (/proc، tasklist، ps)
├── relay.py            # رلهٔ TCP (CONNECT / SOCKS5 / شفاف)
├── upstream.py         # اتصال به پروکسی HTTP یا SOCKS5
├── destination.py      # بازیابی مقصد اصلی (SO_ORIGINAL_DST / جدول WinDivert)
├── server.py           # API داشبورد
├── web/                # رابط تک‌صفحه‌ای (HTML/CSS/JS)
└── platform/
    ├── linux.py        # iptables owner + REDIRECT
    ├── win32.py        # WinDivert
    ├── win32_packets.py# بازنویسی بسته‌های IPv4/IPv6 و checksum
    └── darwin.py       # راهنما و محدودیت macOS
tests/                  # بیش از ۸۰ تست با unittest (بدون نیاز به pytest)
scripts/demo_relay.py    # نمایش رله بدون نیاز به root
docs/how-it-works.md     # توضیح دقیق جریان ترافیک
```

## تست‌ها

```bash
python3 -m unittest discover -s tests -t . -v
```

تست‌ها شامل: پیدا کردن برنامه، handshakeهای HTTP/SOCKS5، رله (CONNECT، SOCKS5، HTTP، شفاف)، بازنویسی بسته‌های IPv4/IPv6 و checksum، داشبورد، حالت `run` و `state`. تست‌هایی که به root/iptables وابسته‌اند (مثلاً نصب واقعی قاعده در Linux) در محیط‌های بدون دسترسی، رفتار خطا را بررسی می‌کنند.

## عیب‌یابی

- **`iptables cannot match sockets by PID`** — هسته یا `iptables` شما `owner` را ندارد (در برخی کانتینرها رایج است). روی میزبان واقعی با `sudo` امتحان کنید؛ در کانتینر باید `--cap-add=NET_ADMIN` و ماژول هسته لازم باشد.
- **پورت رله اشغال است** — `--port` را عوض کنید یا `--port 0` (انتخاب خودکار) در داشبورد.
- **WinDivert یافت نشد** — فایل `WinDivert.dll`/`WinDivert64.dll` را کنار فایل اجرایی بگذارید یا مسیر را با `C2P_WINDIVERT` مشخص کنید (در نسخه فعلی از پوشهٔ برنامه گرفته می‌شود).
- **برنامه‌ای پیدا نشد** — مطمئن شوید برنامه در حال اجراست؛ `c2p find <نام>` را ببینید.

## English summary

c2p resolves an application by name or PID and routes only that application's TCP traffic through an HTTP CONNECT or SOCKS5 proxy. On Linux it uses `iptables` `owner`/`REDIRECT` rules; on Windows it uses WinDivert packet rewriting; on macOS it offers a launch wrapper with proxy environment variables. A local relay (`127.0.0.1:10809` by default) speaks CONNECT/SOCKS5/HTTP and transparently forwards TLS and other protocols. A small web dashboard (`c2p serve`) is included. TCP only; UDP/QUIC is not tunneled (an optional QUIC block is available).
