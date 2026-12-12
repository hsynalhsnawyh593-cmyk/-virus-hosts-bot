import asyncio
import ipaddress
import re
import io
import logging
import random
from urllib.parse import urlparse

import requests
from telegram import (
    Update,
    InlineKeyboardButton,
    InlineKeyboardMarkup
)
from telegram.constants import ChatMemberStatus
from telegram.ext import (
    Application,
    CommandHandler,
    CallbackQueryHandler,
    MessageHandler,
    ContextTypes,
    filters
)

# ==========================================
#                 SETTINGS
# ==========================================

BOT_TOKEN = "9008402781:AAGXtfRfdGCuzp60ynlMv0CIxE24lS5uuUE"
VT_API_KEY = "a8d7942f6bbc48fac6fdd7bb9d9b74223ed1300f4c7a2bb58c0b65a8384d0533"

VT_BASE = "https://www.virustotal.com/api/v3"
MAX_RESULTS = 40

# قنوات الاشتراك الإجباري
CHANNELS = [
    {
        "chat_id": "@Husseinv5",
        "url": "https://t.me/Husseinv5",
        "name": "القناة الأولى"
    },
    {
        "chat_id": "@lJ77B",
        "url": "https://t.me/lJ77B",
        "name": "القناة الثانية"
    }
]

logging.basicConfig(
    format="%(asctime)s - %(levelname)s - %(message)s",
    level=logging.INFO
)

# ==========================================
#          FORCED SUBSCRIPTION
# ==========================================

def subscription_keyboard():
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton(
                f"📢 الانضمام إلى {channel['name']}",
                url=channel["url"]
            )
        ]
        for channel in CHANNELS
    ] + [
        [
            InlineKeyboardButton(
                "✅ تحقق من الاشتراك",
                callback_data="verify_subscription"
            )
        ]
    ])


async def is_subscribed(context, user_id):
    """يتحقق من اشتراك المستخدم في القناتين."""
    for channel in CHANNELS:
        try:
            member = await context.bot.get_chat_member(
                chat_id=channel["chat_id"],
                user_id=user_id
            )

            if member.status in (
                ChatMemberStatus.OWNER,
                ChatMemberStatus.ADMINISTRATOR,
                ChatMemberStatus.MEMBER
            ):
                continue

            if (
                member.status == ChatMemberStatus.RESTRICTED
                and getattr(member, "is_member", False)
            ):
                continue

            return False

        except Exception as error:
            logging.warning(
                "تعذر التحقق من القناة %s: %s",
                channel["chat_id"],
                error
            )
            return False

    return True


async def subscription_required(update, context):
    """يمنع استخدام البوت قبل الاشتراك بالقناتين."""
    user = update.effective_user

    if not user:
        return False

    if await is_subscribed(context, user.id):
        return True

    message = update.effective_message

    if update.callback_query:
        await update.callback_query.answer(
            "اشترك بالقناتين أولاً ثم اضغط تحقق.",
            show_alert=True
        )

    if message:
        await message.reply_text(
            "🔒 **الاشتراك إجباري لاستخدام البوت**\n\n"
            "1️⃣ اشترك بالقناة الأولى.\n"
            "2️⃣ اشترك بالقناة الثانية.\n"
            "3️⃣ اضغط زر تحقق من الاشتراك.\n\n"
            "بعد التحقق ستتمكن من استخدام البوت.",
            reply_markup=subscription_keyboard(),
            parse_mode="Markdown"
        )

    return False


async def verify_subscription(update, context):
    query = update.callback_query
    await query.answer()

    if await is_subscribed(context, query.from_user.id):
        await query.message.reply_text(
            "✅ تم التحقق من اشتراكك بالقناتين.\n"
            "أهلاً بك! يمكنك الآن استخدام البوت.",
            reply_markup=main_keyboard()
        )
    else:
        await query.message.reply_text(
            "❌ لم تشترك في القناتين بعد.\n"
            "اشترك بهما ثم اضغط تحقق مرة أخرى.",
            reply_markup=subscription_keyboard()
        )


# ==========================================
#                 INTERFACE
# ==========================================

def main_keyboard():
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton(
                "🔍 فحص IP",
                callback_data="mode_ip"
            ),
            InlineKeyboardButton(
                "🌐 فحص Domain",
                callback_data="mode_domain"
            )
        ],
        [
            InlineKeyboardButton(
                "🎨 زخرفة الأسماء",
                callback_data="mode_decorate"
            ),
            InlineKeyboardButton(
                "🎯 اقتراح يوزرات",
                callback_data="mode_usernames"
            )
        ],
        [
            InlineKeyboardButton(
                "📁 تحميل آخر النتائج",
                callback_data="download"
            )
        ],
        [
            InlineKeyboardButton(
                "ℹ️ المساعدة",
                callback_data="help"
            )
        ]
    ])


def clean_domain(value):
    value = value.strip()

    if "://" in value:
        value = urlparse(value).hostname or ""

    value = value.rstrip(".").lower()

    try:
        value = value.encode("idna").decode("ascii")
    except Exception:
        raise ValueError("الدومين غير صالح.")

    if len(value) > 253:
        raise ValueError("الدومين طويل جداً.")

    pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}"
        r"[a-z0-9])?\.)+"
        r"[a-z]{2,63}$"
    )

    if not re.match(pattern, value):
        raise ValueError("صيغة الدومين غير صحيحة.")

    return value


# ==========================================
#              VIRUSTOTAL API
# ==========================================

def vt_request(endpoint):
    headers = {
        "x-apikey": VT_API_KEY,
        "accept": "application/json"
    }

    response = requests.get(
        VT_BASE + endpoint,
        headers=headers,
        params={"limit": MAX_RESULTS},
        timeout=30
    )

    if response.status_code == 401:
        raise Exception("مفتاح VirusTotal API غير صحيح.")

    if response.status_code == 403:
        raise Exception(
            "حسابك لا يملك صلاحية الوصول لهذا الطلب."
        )

    if response.status_code == 404:
        raise Exception("لم يتم العثور على البيانات.")

    if response.status_code == 429:
        raise Exception(
            "تجاوزت حد طلبات API. انتظر قليلاً ثم حاول."
        )

    response.raise_for_status()
    return response.json()


def scan_ip(ip):
    result = vt_request(
        f"/ip_addresses/{ip}/resolutions"
    )

    hosts = set()

    for item in result.get("data", []):
        attrs = item.get("attributes", {})
        hostname = attrs.get("host_name")

        if hostname:
            hosts.add(hostname.lower())

    return sorted(hosts), result


def scan_domain(domain):
    # استخراج النطاقات الفرعية
    sub_result = vt_request(
        f"/domains/{domain}/subdomains"
    )

    subdomains = set()

    for item in sub_result.get("data", []):
        name = item.get("id")

        if name:
            subdomains.add(name.lower())

    # استخراج عناوين IP المرتبطة بالدومين
    dns_result = vt_request(
        f"/domains/{domain}/resolutions"
    )

    ips = set()

    for item in dns_result.get("data", []):
        attrs = item.get("attributes", {})
        ip = attrs.get("ip_address")

        if ip:
            ips.add(ip)

    return sorted(subdomains), sorted(ips), (
        sub_result,
        dns_result
    )


# ==========================================
#       NAME DECORATION / USERNAME IDEAS
# ==========================================

ARABIC_FRAMES = [
    lambda x: f"『 {x} 』",
    lambda x: f"【 {x} 】",
    lambda x: f"꧁ {x} ꧂",
    lambda x: f"༺ {x} ༻",
    lambda x: f"★彡 {x} 彡★",
    lambda x: f"✦ {x} ✦",
    lambda x: f"◥ {x} ◤",
    lambda x: f"〆 {x} 〆",
    lambda x: f"𓆩 {x} 𓆪",
    lambda x: f"♛ {x} ♛",
]

LATIN_FONTS = {
    "a": "𝒶", "b": "𝒷", "c": "𝒸", "d": "𝒹", "e": "ℯ",
    "f": "𝒻", "g": "ℊ", "h": "𝒽", "i": "𝒾", "j": "𝒿",
    "k": "𝓀", "l": "𝓁", "m": "𝓂", "n": "𝓃", "o": "ℴ",
    "p": "𝓅", "q": "𝓆", "r": "𝓇", "s": "𝓈", "t": "𝓉",
    "u": "𝓊", "v": "𝓋", "w": "𝓌", "x": "𝓍", "y": "𝓎", "z": "𝓏"
}


def decorate_name(name):
    name = name.strip()
    if not name:
        raise ValueError("أرسل اسماً أولاً.")
    if len(name) > 60:
        raise ValueError("الاسم طويل جداً؛ الحد 60 حرفاً.")

    results = [func(name) for func in ARABIC_FRAMES]
    fancy = "".join(LATIN_FONTS.get(ch.lower(), ch) for ch in name)
    results.extend([
        f"✨ {name} ✨",
        f"『{name}』",
        f"♕ {name} ♕",
        f"彡{name}彡",
        f"• {name} •",
        f"{fancy}"
    ])
    # إزالة التكرار مع الحفاظ على الترتيب
    return list(dict.fromkeys(results))


def make_username_ideas(seed):
    """Generate Telegram-compatible username ideas; availability is NOT checked."""
    seed = seed.strip().lower().replace(" ", "")
    seed = re.sub(r"[^a-z0-9_]", "", seed)
    if not seed:
        raise ValueError("أرسل كلمة إنجليزية أو أرقاماً لتوليد اليوزرات.")

    words = ["", "x", "vip", "pro", "real", "one", "iq", "_", "official"]
    candidates = set()
    for suffix in words:
        candidates.add(seed + suffix)
        candidates.add(suffix + seed)
    for number in (7, 9, 10, 11, 77, 99, 100, 101, 111, 123, 777, 999):
        candidates.add(seed + str(number))
        candidates.add(seed + "_" + str(number))

    valid = []
    for username in candidates:
        username = username.strip("_")
        if (5 <= len(username) <= 32
                and username[0].isalpha()
                and re.fullmatch(r"[a-zA-Z0-9_]+", username)):
            valid.append(username)

    random.shuffle(valid)
    return valid[:25]


# ==========================================
#                  START
# ==========================================

async def start(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE
):
    context.user_data["mode"] = None

    if not await subscription_required(update, context):
        return

    text = (
        "🛡️ أهلاً بك في Virus Hosts Bot\n\n"
        "استخراج معلومات DNS من VirusTotal\n\n"
        "اختر نوع الفحص من الأزرار بالأسفل:"
    )

    await update.message.reply_text(
        text,
        reply_markup=main_keyboard()
    )


async def help_command(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE
):
    if not await subscription_required(update, context):
        return

    text = (
        "ℹ️ طريقة الاستخدام:\n\n"
        "1️⃣ اضغط فحص IP وأرسل عنوان IP.\n"
        "2️⃣ اضغط فحص Domain وأرسل الدومين.\n"
        "3️⃣ انتظر استخراج النتائج.\n"
        "4️⃣ تستطيع تحميل النتائج TXT.\n\n"
        "ملاحظة: النتائج تعتمد على البيانات "
        "المتاحة وصلاحيات VirusTotal API."
    )

    await update.message.reply_text(text)


# ==========================================
#              BUTTON HANDLER
# ==========================================

async def buttons(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE
):
    query = update.callback_query

    if query.data == "verify_subscription":
        await verify_subscription(update, context)
        return

    if not await subscription_required(update, context):
        return

    await query.answer()

    if query.data == "mode_ip":
        context.user_data["mode"] = "ip"

        await query.edit_message_text(
            "🔍 أرسل عنوان IP الآن:\n\n"
            "مثال: 8.8.8.8"
        )

    elif query.data == "mode_domain":
        context.user_data["mode"] = "domain"

        await query.edit_message_text(
            "🌐 أرسل الدومين الآن:\n\n"
            "مثال: example.com"
        )

    elif query.data == "mode_decorate":
        context.user_data["mode"] = "decorate"
        await query.edit_message_text(
            "🎨 أرسل الاسم الذي تريد زخرفته:\n\n"
            "مثال: Mustafa أو مصطفى"
        )

    elif query.data == "mode_usernames":
        context.user_data["mode"] = "usernames"
        await query.edit_message_text(
            "🎯 أرسل كلمة إنجليزية أو اسماً لاتينياً لتوليد يوزرات مقترحة:\n\n"
            "مثال: mustafa\n\n"
            "ملاحظة: هذه اقتراحات فقط، ولم يتم التحقق من توفرها."
        )

    elif query.data == "download":
        data = context.user_data.get("last_result")

        if not data:
            await query.message.reply_text(
                "❌ لا توجد نتائج محفوظة."
            )
            return

        file = io.BytesIO(data.encode("utf-8"))
        file.name = "virus_hosts_results.txt"

        await query.message.reply_document(
            document=file,
            caption="📁 نتائج الفحص"
        )

    elif query.data == "help":
        await query.message.reply_text(
            "اختر IP أو Domain من القائمة الرئيسية.",
            reply_markup=main_keyboard()
        )


# ==========================================
#               SCAN HANDLER
# ==========================================

async def handle_text(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE
):
    if not await subscription_required(update, context):
        return

    mode = context.user_data.get("mode")
    value = update.message.text.strip()

    if not mode:
        await update.message.reply_text(
            "اختر نوع الفحص أولاً:",
            reply_markup=main_keyboard()
        )
        return

    if not BOT_TOKEN or not VT_API_KEY:
        await update.message.reply_text(
            "❌ ضع مفاتيح API في إعدادات الكود أولاً."
        )
        return

    status = await update.message.reply_text(
        "⏳ جاري الاتصال بـ VirusTotal...\n"
        "يرجى الانتظار."
    )

    try:
        if mode == "decorate":
            results = decorate_name(value)
            result_text = "🎨 زخارف الاسم\n━━━━━━━━━━━━\n" + "\n".join(results)
            context.user_data["last_result"] = result_text
            context.user_data["mode"] = None
            await status.delete()
            await update.message.reply_text(
                result_text,
                reply_markup=main_keyboard()
            )
            return

        elif mode == "usernames":
            results = make_username_ideas(value)
            result_text = (
                "🎯 اقتراحات يوزرات تيليجرام\n"
                "━━━━━━━━━━━━━━━━\n"
                + "\n".join("@" + item for item in results)
                + "\n\n⚠️ اقتراحات غير مفحوصة؛ التوفر غير مضمون."
            )
            context.user_data["last_result"] = result_text
            context.user_data["mode"] = None
            await status.delete()
            await update.message.reply_text(
                result_text,
                reply_markup=main_keyboard()
            )
            return

        elif mode == "ip":
            try:
                ip = str(ipaddress.ip_address(value))
            except ValueError:
                raise ValueError("عنوان IP غير صحيح.")

            if not ipaddress.ip_address(ip).is_global:
                raise ValueError(
                    "استخدم عنوان IP عام فقط."
                )

            hosts, raw = await asyncio.to_thread(
                scan_ip, ip
            )

            lines = [
                "🛡️ VIRUSTOTAL RESULTS",
                "━━━━━━━━━━━━━━━━",
                f"🔍 IP: {ip}",
                f"📊 عدد الهوستات: {len(hosts)}",
                "━━━━━━━━━━━━━━━━",
                ""
            ]

            if hosts:
                lines.extend(hosts)
            else:
                lines.append(
                    "لم يتم العثور على هوستات."
                )

            if raw.get("links", {}).get("next"):
                lines.extend([
                    "",
                    "ℹ️ توجد صفحات إضافية "
                    "لم يتم تحميلها في هذا الإصدار."
                ])

            title = "IP"

        else:
            domain = clean_domain(value)

            subdomains, ips, raw = await asyncio.to_thread(
                scan_domain, domain
            )

            sub_raw, dns_raw = raw

            lines = [
                "🛡️ VIRUSTOTAL RESULTS",
                "━━━━━━━━━━━━━━━━",
                f"🌐 Domain: {domain}",
                f"📊 عدد النطاقات الفرعية: {len(subdomains)}",
                f"📡 عدد عناوين IP: {len(ips)}",
                "━━━━━━━━━━━━━━━━",
                "",
                "🌐 SUBDOMAINS:"
            ]

            lines.extend(
                subdomains if subdomains
                else ["لا توجد نتائج."]
            )

            lines.extend([
                "",
                "📡 IP ADDRESSES:"
            ])

            lines.extend(
                ips if ips else ["لا توجد نتائج."]
            )

            if (
                sub_raw.get("links", {}).get("next")
                or dns_raw.get("links", {}).get("next")
            ):
                lines.extend([
                    "",
                    "ℹ️ توجد صفحات إضافية "
                    "لم يتم تحميلها في هذا الإصدار."
                ])

            title = "DOMAIN"

        result_text = "\n".join(lines)

        context.user_data["last_result"] = result_text
        context.user_data["mode"] = None

        await status.delete()

        # إرسال النتائج بشكل مقسم
        chunks = [
            result_text[i:i + 3900]
            for i in range(0, len(result_text), 3900)
        ]

        for i, chunk in enumerate(chunks):
            await update.message.reply_text(
                chunk,
                reply_markup=(
                    main_keyboard()
                    if i == len(chunks) - 1
                    else None
                )
            )

    except ValueError as error:
        await status.edit_text(
            f"⚠️ {error}\n\nحاول مرة ثانية."
        )

    except requests.exceptions.HTTPError as error:
        logging.error("API error: %s", error)

        await status.edit_text(
            "❌ حدث خطأ من VirusTotal API.\n"
            "تحقق من صلاحية المفتاح وحدود الاستخدام."
        )

    except Exception as error:
        logging.exception("Scan error")

        await status.edit_text(
            f"❌ حدث خطأ:\n{error}"
        )


# ==========================================
#                 MAIN
# ==========================================

def main():
    if (
        BOT_TOKEN == "ضع توكن بوت تيليجرام هنا"
        or VT_API_KEY == "ضع مفتاح VirusTotal API هنا"
        or not BOT_TOKEN
        or not VT_API_KEY
    ):
        print("ضع مفاتيح API داخل الكود أولاً.")
        return

    app = Application.builder().token(
        BOT_TOKEN
    ).build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_command))

    app.add_handler(
        CallbackQueryHandler(buttons)
    )

    app.add_handler(
        MessageHandler(
            filters.TEXT & ~filters.COMMAND,
            handle_text
        )
    )

    print("Virus Hosts Bot is running...")

    app.run_polling()


if __name__ == "__main__":
    main()
