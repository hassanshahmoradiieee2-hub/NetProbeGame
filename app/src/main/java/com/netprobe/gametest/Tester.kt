package com.netprobe.gametest

import java.net.*
import javax.net.ssl.*
import kotlin.math.abs

data class Target(val name: String, val host: String, val port: Int, val proto: String, val sni: String)

data class Result(
    val target: Target, val resolvedIp: String, val samples: Int, val ok: Int,
    val lossPct: Double, val min: Double, val avg: Double, val max: Double, val jitter: Double,
    val tlsSni: String, val tlsNeutral: String, val verdict: String, val failKind: String
)

object Tester {
    private val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
        override fun checkClientTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) {}
        override fun checkServerTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) {}
        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
    })

    private fun classify(e: Exception): String {
        val m = (e.message ?: "").lowercase()
        return when {
            e is SocketTimeoutException || "timed out" in m -> "TIMEOUT"
            "reset" in m || "broken pipe" in m -> "RESET"
            "refused" in m -> "REFUSED"
            "unreachable" in m -> "UNREACHABLE"
            else -> "ERR"
        }
    }

    private fun tcp(a: InetAddress, p: Int, to: Int): Pair<Double, String> {
        val s = Socket()
        val t0 = System.nanoTime()
        return try {
            s.connect(InetSocketAddress(a, p), to)
            Pair((System.nanoTime() - t0) / 1e6, "OK")
        } catch (e: Exception) {
            Pair(-1.0, classify(e))
        } finally {
            try { s.close() } catch (_: Exception) {}
        }
    }

    private fun udp(a: InetAddress, p: Int, to: Int): Pair<Double, String> {
        val s = DatagramSocket()
        val t0 = System.nanoTime()
        fun ms() = (System.nanoTime() - t0) / 1e6
        return try {
            s.soTimeout = to
            s.connect(a, p)
            val buf = ByteArray(32) { it.toByte() }
            s.send(DatagramPacket(buf, buf.size))
            s.receive(DatagramPacket(ByteArray(1500), 1500))
            Pair(ms(), "REPLY")
        } catch (e: PortUnreachableException) {
            Pair(ms(), "ICMP_UNREACH")
        } catch (e: SocketTimeoutException) {
            Pair(-1.0, "NO_RESPONSE")
        } catch (e: Exception) {
            Pair(-1.0, classify(e))
        } finally {
            s.close()
        }
    }

    private fun tls(a: InetAddress, p: Int, sni: String, to: Int): String {
        val raw = Socket()
        return try {
            raw.connect(InetSocketAddress(a, p), to)
            raw.soTimeout = to
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, trustAll, null)
            val ss = ctx.socketFactory.createSocket(raw, sni, p, true) as SSLSocket
            val prm = ss.sslParameters
            prm.serverNames = listOf(SNIHostName(sni))
            ss.sslParameters = prm
            ss.startHandshake()
            "OK"
        } catch (e: SSLException) {
            val k = classify(e)
            if (k == "ERR") "ALERT" else k
        } catch (e: Exception) {
            classify(e)
        } finally {
            try { raw.close() } catch (_: Exception) {}
        }
    }

    private fun isIp(h: String) = h.contains(':') || Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$").matches(h)

    fun run(t: Target, n: Int, progress: (String) -> Unit): Result {
        val addr = try {
            InetAddress.getByName(t.host)
        } catch (e: Exception) {
            return Result(t, "", 0, 0, 100.0, 0.0, 0.0, 0.0, 0.0, "-", "-", "DNS_FAIL", "DNS")
        }
        val rtts = ArrayList<Double>()
        val kinds = HashMap<String, Int>()
        for (i in 1..n) {
            progress("${t.name}: $i/$n")
            val (rtt, st) = if (t.proto == "UDP") udp(addr, t.port, 1500) else tcp(addr, t.port, 3000)
            kinds[st] = (kinds[st] ?: 0) + 1
            if (rtt >= 0) rtts.add(rtt)
            Thread.sleep(200)
        }
        val ok = rtts.size
        val loss = (n - ok) * 100.0 / n
        val avg = if (ok > 0) rtts.average() else 0.0
        var jit = 0.0
        if (ok > 1) jit = (1 until ok).map { abs(rtts[it] - rtts[it - 1]) }.average()
        val fail = kinds.filterKeys { it != "OK" && it != "REPLY" && it != "ICMP_UNREACH" }
            .maxByOrNull { it.value }?.key ?: "-"

        var tlsSni = "-"
        var tlsNeutral = "-"
        if (t.proto == "TLS") {
            progress("${t.name}: TLS/SNI test")
            val sni = t.sni.ifBlank { t.host }
            tlsSni = if (isIp(sni)) "N/A" else tls(addr, t.port, sni, 4000)
            tlsNeutral = tls(addr, t.port, "www.example.com", 4000)
        }
        val bad = setOf("TIMEOUT", "RESET")
        val verdict = when {
            t.proto == "UDP" && ok == 0 -> "UDP_NO_RESPONSE_INCONCLUSIVE"
            ok == 0 -> when (fail) {
                "RESET" -> "RESET_DPI_SUSPECT"
                "TIMEOUT" -> "BLOCKED_OR_DROPPED"
                "REFUSED" -> "PORT_CLOSED"
                else -> "UNREACHABLE"
            }
            t.proto == "TLS" && tlsSni in bad && tlsNeutral !in bad -> "SNI_FILTERING"
            loss >= 5 -> "PACKET_LOSS"
            jit > maxOf(30.0, avg * 0.5) -> "UNSTABLE_PING"
            else -> "OK"
        }
        return Result(t, addr.hostAddress ?: "", n, ok, loss,
            rtts.minOrNull() ?: 0.0, avg, rtts.maxOrNull() ?: 0.0, jit, tlsSni, tlsNeutral, verdict, fail)
    }
}
