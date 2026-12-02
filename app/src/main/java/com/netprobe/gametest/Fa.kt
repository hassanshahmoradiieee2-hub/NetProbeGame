package com.netprobe.gametest

object Fa {
    fun verdict(v: String): String = when {
        v == "OK" -> "سالم است."
        v == "ALL_OK" || v == "NO_PROBLEM_FOUND" -> "مشکلی پیدا نشد."
        v == "WORKING" -> "کار می‌کند."
        v == "PACKET_LOSS" -> "از دست رفتن بسته: ۵٪ یا بیشتر از نمونه‌ها بی‌پاسخ ماند."
        v == "UNSTABLE_PING" -> "پینگ ناپایدار است (jitter بالا)."
        v == "BLOCKED_OR_DROPPED" -> "هیچ پاسخی نیامد: بسته‌ها در مسیر drop می‌شوند یا IP/پورت مسدود است."
        v == "RESET_DPI_SUSPECT" -> "اتصال با RST قطع شد؛ مشکوک به DPI یا فیلتر."
        v == "PORT_CLOSED" -> "پورت در مقصد بسته است."
        v == "UNREACHABLE" -> "مقصد در دسترس نیست."
        v == "NO_RESPONSE_INCONCLUSIVE" -> "پاسخی نیامد، ولی نتیجه قطعی نیست؛ ممکن است سرور به این پکت جواب ندهد."
        v == "DNS_FAIL" -> "نام دامنه resolve نشد."
        v == "SKIPPED" -> "این تست اجرا نشد."
        v == "SNI_FILTERING" -> "فقط با SNI واقعی اتصال قطع می‌شود: نشانه‌ی فیلترینگ بر پایه‌ی SNI."
        v == "BLOCKED_OR_RESET_ALL" -> "حتی با SNI خنثی هم اتصال قطع می‌شود: مسدودی در سطح IP یا پورت."
        v.startsWith("HANDSHAKE_") -> "هندشیک TLS کامل نشد."
        v == "SYN_NO_REPLY" -> "به SYN جواب نیامد: IP/پورت مسدود است یا بسته‌ها گم می‌شوند."
        v == "NO_REPLY" -> "در این ضبط هیچ پاسخی از این مقصد نیامد."
        v == "INBOUND_ONLY" -> "ترافیک فقط از سمت مقابل شروع شده است."
        v == "REPLIES_STOPPED" -> "پاسخ‌ها وسط کار متوقف شد در حالی که ارسال ادامه داشت."
        v == "STALLS" -> "وقفه‌های طولانی بی‌پاسخ در جریان دیده شد."
        v == "FEW_PACKETS" -> "تعداد بسته‌ها کم است؛ نتیجه قطعی نیست."
        v == "ERROR" -> "خطا در خواندن یا تحلیل فایل."
        else -> ""
    }
}
