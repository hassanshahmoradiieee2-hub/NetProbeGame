
package com.netprobe.gametest

import java.net.*
import java.util.Locale
import javax.net.ssl.*
import kotlin.math.abs
import kotlin.math.ceil

data class Row(
    val test: String,
    val verdict: String,
    val detail: String,
    val loss: Double = 0.0,
    val min: Double = 0.0,
    val avg: Double = 0.0,
    val max: Double = 0.0,
    val jitter: Double = 0.0,
    val hasStats: Boolean = false,
    val tgtIp: String = "",
    val tgtPort: Int = 0,
    val proto: String = "",
    val payloadHex: String = "",
    val detailFa: String = "",
    // This distinguishes connection failures / missing UDP replies
    // from measured network packet loss.
    val lossLabel: String = "loss"
)

object Tester {

    private val trustAll = arrayOf<TrustManager>(
        object : X509TrustManager {
            override fun checkClientTrusted(
                c: Array<java.security.cert.X509Certificate>?,
                a: String?
            ) {}

            override fun checkServerTrusted(
                c: Array<java.security.cert.X509Certificate>?,
                a: String?
            ) {}

            override fun getAcceptedIssuers():
                Array<java.security.cert.X509Certificate> = arrayOf()
        }
    )

    private fun classify(e: Exception): String {
        val message = (e.message ?: "").lowercase(Locale.ROOT)

        return when {
            e is SocketTimeoutException || "timed out" in message ->
                "TIMEOUT"

            "reset" in message || "broken pipe" in message ->
                "RESET"

            "refused" in message ->
                "REFUSED"

            "unreachable" in message || e is NoRouteToHostException ->
                "UNREACHABLE"

            else ->
                "ERR"
        }
    }

    fun isIp(host: String): Boolean {
        return host.contains(':') ||
            Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$").matches(host)
    }

    private fun fmt(value: Double): String {
        return String.format(Locale.US, "%.1f", value)
    }

    private fun tcpConnect(
        address: InetAddress,
        port: Int,
        timeoutMs: Int
    ): Pair<Double, String> {

        val socket = Socket()
        val started = System.nanoTime()

        return try {
            socket.connect(
                InetSocketAddress(address, port),
                timeoutMs
            )

            Pair(
                (System.nanoTime() - started) / 1e6,
                "CONNECTED"
            )
        } catch (e: Exception) {
            Pair(-1.0, classify(e))
        } finally {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun udpRequestReply(
        address: InetAddress,
        port: Int,
        timeoutMs: Int,
        payload: ByteArray
    ): Pair<Double, String> {

        val socket = DatagramSocket()
        val started = System.nanoTime()

        return try {
            socket.soTimeout = timeoutMs
            socket.connect(address, port)

            socket.send(
                DatagramPacket(payload, payload.size)
            )

            val response = DatagramPacket(
                ByteArray(4096),
                4096
            )

            socket.receive(response)

            Pair(
                (System.nanoTime() - started) / 1e6,
                "REPLY"
            )

        } catch (e: PortUnreachableException) {
            Pair(-1.0, "ICMP_UNREACH")

        } catch (e: SocketTimeoutException) {
            Pair(-1.0, "NO_RESPONSE")

        } catch (e: Exception) {
            Pair(-1.0, classify(e))

        } finally {
            socket.close()
        }
    }

    private fun percentile(
        values: List<Double>,
        fraction: Double
    ): Double {

        if (values.isEmpty()) return 0.0

        val sorted = values.sorted()

        val index = (
            ceil(fraction * sorted.size).toInt() - 1
        ).coerceIn(0, sorted.lastIndex)

        return sorted[index]
    }

    private fun calculateJitter(
        values: List<Double>
    ): Double {

        if (values.size < 2) return 0.0

        return (1 until values.size)
            .map {
                abs(values[it] - values[it - 1])
            }
            .average()
    }

    private fun tls(
        address: InetAddress,
        port: Int,
        sni: String,
        timeoutMs: Int
    ): String {

        val raw = Socket()

        return try {
            raw.connect(
                InetSocketAddress(address, port),
                timeoutMs
            )

            raw.soTimeout = timeoutMs

            val context = SSLContext.getInstance("TLS")

            // Diagnostic-only certificate trust.
            // This measures handshake reachability, not certificate validity.
            context.init(null, trustAll, null)

            val ssl = context.socketFactory.createSocket(
                raw,
                sni,
                port,
                true
            ) as SSLSocket

            val parameters = ssl.sslParameters
            parameters.serverNames = listOf(SNIHostName(sni))
            ssl.sslParameters = parameters

            ssl.startHandshake()

            "OK"

        } catch (e: SSLException) {
            val result = classify(e)

            if (result == "ERR") "ALERT" else result

        } catch (e: Exception) {
            classify(e)

        } finally {
            try {
                raw.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun summarizeTcp(
        address: InetAddress,
        port: Int,
        samples: Int,
        rtts: List<Double>,
        outcomes: Map<String, Int>
    ): Row {

        val connected = rtts.size
        val failed = samples - connected

        val failurePercent =
            failed * 100.0 / samples

        val average =
            if (rtts.isEmpty()) 0.0 else rtts.average()

        val jitter =
            calculateJitter(rtts)

        val dominantFailure = outcomes
            .filterKeys { it != "CONNECTED" }
            .maxByOrNull { it.value }
            ?.key ?: "-"

        val verdict = when {
            connected == 0 -> when (dominantFailure) {
                "RESET" -> "RESET_DPI_SUSPECT"
                "TIMEOUT" -> "TCP_CONNECT_TIMEOUT"
                "REFUSED" -> "PORT_CLOSED"
                "UNREACHABLE" -> "UNREACHABLE"
                else -> "TCP_CONNECT_FAILED"
            }

            failed > 0 ->
                "TCP_INTERMITTENT_FAILURE"

            jitter > maxOf(30.0, average * 0.5) ->
                "TCP_CONNECT_UNSTABLE"

            else ->
                "OK"
        }

        val breakdown = outcomes.entries
            .sortedByDescending { it.value }
            .joinToString(" ") {
                "${it.key}=${it.value}"
            }

        val p95 = percentile(rtts, 0.95)

        val detail =
            "TCP connect attempts: $connected/$samples successful; " +
            "$failed failed (${fmt(failurePercent)}%). " +
            "$breakdown. P95 connect time: ${fmt(p95)} ms."

        val detailFa =
            "${Fa.verdict(verdict)}\n" +
            "اتصال TCP موفق: $connected از $samples؛ " +
            "ناموفق: $failed از $samples " +
            "(${fmt(failurePercent)}٪).\n" +
            "جزئیات: $breakdown\n" +
            "صدک ۹۵ زمان برقراری اتصال: ${fmt(p95)} میلی‌ثانیه.\n" +
            "این درصد، نرخ شکست اتصال TCP است و Packet Loss واقعی شبکه را اندازه‌گیری نمی‌کند."

        return Row(
            test = "TCP connect",
            verdict = verdict,
            detail = detail,
            loss = failurePercent,
            min = rtts.minOrNull() ?: 0.0,
            avg = average,
            max = rtts.maxOrNull() ?: 0.0,
            jitter = jitter,
            hasStats = true,
            tgtIp = address.hostAddress ?: "",
            tgtPort = port,
            proto = "TCP",
            detailFa = detailFa,
            lossLabel = "connect-failure"
        )
    }

    private fun summarizeUdp(
        address: InetAddress,
        port: Int,
        payload: ByteArray,
        samples: Int,
        rtts: List<Double>,
        outcomes: Map<String, Int>
    ): Row {

        val replies = rtts.size
        val noReply = samples - replies

        val noReplyPercent =
            noReply * 100.0 / samples

        val average =
            if (rtts.isEmpty()) 0.0 else rtts.average()

        val jitter =
            calculateJitter(rtts)

        val unreachable =
            outcomes["ICMP_UNREACH"] ?: 0

        val verdict = when {
            replies == 0 && unreachable > 0 ->
                "UDP_ICMP_UNREACHABLE"

            replies == 0 ->
                "NO_RESPONSE_INCONCLUSIVE"

            noReply > 0 ->
                "UDP_INTERMITTENT_NO_REPLY"

            jitter > maxOf(30.0, average * 0.5) ->
                "UDP_RESPONSE_UNSTABLE"

            else ->
                "OK"
        }

        val breakdown = outcomes.entries
            .sortedByDescending { it.value }
            .joinToString(" ") {
                "${it.key}=${it.value}"
            }

        val p95 = percentile(rtts, 0.95)

        val hex = payload
            .take(48)
            .joinToString("") {
                "%02X".format(it)
            }

        val detail =
            "UDP request/reply (echo-style): replies $replies/$samples; " +
            "no response $noReply/$samples " +
            "(${fmt(noReplyPercent)}%). $breakdown. " +
            "P95 response time: ${fmt(p95)} ms."

        val detailFa =
            "${Fa.verdict(verdict)}\n" +
            "پاسخ UDP: $replies از $samples؛ " +
            "بدون پاسخ: $noReply از $samples " +
            "(${fmt(noReplyPercent)}٪).\n" +
            "جزئیات: $breakdown\n" +
            "صدک ۹۵ زمان پاسخ: ${fmt(p95)} میلی‌ثانیه.\n" +
            "بی‌پاسخ ماندن به‌تنهایی Packet Loss یا فیلترینگ را ثابت نمی‌کند؛ " +
            "ممکن است سرویس مقصد به این Payload پاسخ ندهد."

        return Row(
            test = "UDP request/reply",
            verdict = verdict,
            detail = detail,
            loss = noReplyPercent,
            min = rtts.minOrNull() ?: 0.0,
            avg = average,
            max = rtts.maxOrNull() ?: 0.0,
            jitter = jitter,
            hasStats = true,
            tgtIp = address.hostAddress ?: "",
            tgtPort = port,
            proto = "UDP",
            payloadHex = hex,
            detailFa = detailFa,
            lossLabel = "no-response"
        )
    }

    fun dns(
        host: String
    ): Pair<Row, InetAddress?> {

        if (isIp(host)) {
            return Pair(
                Row(
                    "DNS",
                    "SKIPPED",
                    "host is already an IP address",
                    detailFa = "میزبان از قبل IP است؛ نیازی به DNS نیست."
                ),
                InetAddress.getByName(host)
            )
        }

        val started = System.nanoTime()

        return try {
            val all = InetAddress.getAllByName(host)

            val ms =
                (System.nanoTime() - started) / 1e6

            val ips = all.joinToString(", ") {
                it.hostAddress ?: ""
            }

            val chosen =
                all.firstOrNull { it is Inet4Address } ?: all[0]

            Pair(
                Row(
                    "DNS",
                    "OK",
                    String.format(
                        Locale.US,
                        "%.1f ms -> %s",
                        ms,
                        ips
                    ),
                    min = ms,
                    avg = ms,
                    max = ms,
                    hasStats = true,
                    detailFa = String.format(
                        Locale.US,
                        "ترجمه دامنه در %.1f میلی‌ثانیه انجام شد: %s",
                        ms,
                        ips
                    )
                ),
                chosen
            )

        } catch (e: Exception) {
            Pair(
                Row(
                    "DNS",
                    "DNS_FAIL",
                    "cannot resolve $host: ${e.message ?: e.javaClass.simpleName}",
                    detailFa = "دامنه $host ترجمه نشد: ${e.message ?: e.javaClass.simpleName}"
                ),
                null
            )
        }
    }

    // Measures TCP connection establishment time.
    // It is not ICMP ping. TCP retransmissions, duplicate ACKs
    // and zero-window events must be analyzed from a PCAP.
    fun tcpPing(
        address: InetAddress,
        port: Int,
        n: Int,
        progress: (String) -> Unit
    ): Row {

        val samples = n.coerceIn(1, 200)

        val rtts = ArrayList<Double>()
        val outcomes = LinkedHashMap<String, Int>()

        for (i in 1..samples) {
            progress("TCP connect $i/$samples")

            val (time, result) =
                tcpConnect(address, port, 3000)

            outcomes[result] =
                (outcomes[result] ?: 0) + 1

            if (time >= 0) {
                rtts.add(time)
            }

            if (i < samples) {
                Thread.sleep(250)
            }
        }

        return summarizeTcp(
            address,
            port,
            samples,
            rtts,
            outcomes
        )
    }

    // Sends the specified payload and waits for a response.
    // This is useful only when the destination is expected
    // to answer that payload (for example, an echo service).
    fun udpProbe(
        address: InetAddress,
        port: Int,
        n: Int,
        payload: ByteArray,
        progress: (String) -> Unit
    ): Row {

        val samples = n.coerceIn(1, 200)

        val rtts = ArrayList<Double>()
        val outcomes = LinkedHashMap<String, Int>()

        for (i in 1..samples) {
            progress("UDP request/reply $i/$samples")

            val (time, result) =
                udpRequestReply(
                    address,
                    port,
                    1500,
                    payload
                )

            outcomes[result] =
                (outcomes[result] ?: 0) + 1

            if (time >= 0) {
                rtts.add(time)
            }

            if (i < samples) {
                Thread.sleep(250)
            }
        }

        return summarizeUdp(
            address,
            port,
            payload,
            samples,
            rtts,
            outcomes
        )
    }

    fun tlsCheck(
        address: InetAddress,
        port: Int,
        host: String,
        sniIn: String,
        progress: (String) -> Unit
    ): Row {

        progress("TLS / SNI check")

        val sni =
            sniIn.ifBlank { host }

        if (isIp(sni)) {
            return Row(
                test = "TLS/SNI",
                verdict = "SKIPPED",
                detail = "enter a domain as host or SNI",
                tgtIp = address.hostAddress ?: "",
                tgtPort = port,
                proto = "TCP",
                detailFa = "برای اجرای تست SNI باید نام دامنه وارد شود."
            )
        }

        val real =
            tls(address, port, sni, 4000)

        val neutral =
            tls(address, port, "www.example.com", 4000)

        val suspicious =
            setOf("TIMEOUT", "RESET")

        val verdict = when {
            real == "OK" ->
                "OK"

            real in suspicious && neutral !in suspicious ->
                "SNI_FILTERING_SUSPECT"

            real in suspicious && neutral in suspicious ->
                "BOTH_SNI_ATTEMPTS_FAILED"

            else ->
                "TLS_HANDSHAKE_$real"
        }

        val detail =
            "real SNI=$sni: $real; " +
            "comparison SNI=www.example.com: $neutral. " +
            "This comparison is indicative, not proof of DPI."

        val detailFa =
            "${Fa.verdict(verdict)}\n" +
            "SNI واقعی ($sni): $real\n" +
            "SNI مقایسه‌ای (www.example.com): $neutral\n" +
            "این مقایسه نشانه احتمالی است و به‌تنهایی فیلترینگ DPI را اثبات نمی‌کند."

        return Row(
            test = "TLS/SNI",
            verdict = verdict,
            detail = detail,
            tgtIp = address.hostAddress ?: "",
            tgtPort = port,
            proto = "TCP",
            detailFa = detailFa
        )
    }
}
