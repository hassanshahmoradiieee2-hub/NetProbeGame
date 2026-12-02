data class Row(
    val test: String, val verdict: String, val detail: String,
    val loss: Double = 0.0, val min: Double = 0.0, val avg: Double = 0.0,
    val max: Double = 0.0, val jitter: Double = 0.0, val hasStats: Boolean = false,
    val tgtIp: String = "", val tgtPort: Int = 0, val proto: String = "", val payloadHex: String = "",
    val detailFa: String = ""
)
