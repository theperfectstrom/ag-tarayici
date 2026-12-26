package com.umut.agtarayici

import com.umut.agtarayici.net.DnsCodec
import com.umut.agtarayici.net.Ipv4
import com.umut.agtarayici.net.Mac
import com.umut.agtarayici.net.Mdns
import com.umut.agtarayici.net.MiniHttp
import com.umut.agtarayici.net.NeighborTable
import com.umut.agtarayici.net.NetBios
import com.umut.agtarayici.net.Ssdp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class NetCodecTest {
    @Test
    fun ipv4ParsesFormatsAndRejectsInvalid() {
        val address = Ipv4.parse("192.168.1.42")!!
        assertEquals("192.168.1.42", Ipv4.format(address))
        assertNull(Ipv4.parse("192.168.1"))
        assertNull(Ipv4.parse("192.168.1.256"))
        assertNull(Ipv4.parse("192.168.01.1"))
        assertTrue(Ipv4.sortKey(Ipv4.parse("192.168.1.200")!!) > Ipv4.sortKey(Ipv4.parse("10.0.0.1")!!))
    }

    @Test
    fun hostsExcludeNetworkAndBroadcastAndClampWideNetworks() {
        val address = Ipv4.parse("192.168.1.42")!!
        val hosts = Ipv4.hosts(address, 24)
        assertEquals(254, hosts.size)
        assertEquals("192.168.1.1", Ipv4.format(hosts.first()))
        assertEquals("192.168.1.254", Ipv4.format(hosts.last()))
        assertEquals(254, Ipv4.hosts(Ipv4.parse("10.20.30.40")!!, 8).size)
        assertEquals("10.20.30.0/24", Ipv4.subnetText(Ipv4.parse("10.20.30.40")!!, 8))
        assertEquals(1022, Ipv4.hosts(address, 22).size)
        assertEquals("42.1.168.192.in-addr.arpa", Ipv4.reverseName(address))
    }

    @Test
    fun macNormalizesAndDetectsRandomized() {
        assertEquals("C0:B1:01:0B:66:93", Mac.normalize("c0-b1-01-0b-66-93"))
        assertNull(Mac.normalize("00:00:00:00:00:00"))
        assertNull(Mac.normalize("zz:00:00:00:00:00"))
        assertTrue(Mac.isRandomized("16:85:5F:BA:DB:AA"))
        assertFalse(Mac.isRandomized("C0:B1:01:0B:66:93"))
        assertEquals("C0B101", Mac.ouiPrefix("C0:B1:01:0B:66:93"))
    }

    @Test
    fun dnsQueryRoundTripsAndParsesCompressedAnswers() {
        val query = DnsCodec.query(0x1234, listOf("_http._tcp.local"), DnsCodec.TYPE_PTR, unicastResponse = true)
        assertEquals(0x1234, DnsCodec.transactionId(query))
        assertEquals(0x80, query[query.size - 2].toInt() and 0xFF) // QU biti

        val packet = DnsResponseBuilder()
            .ptr("_http._tcp.local", "Bahce._http._tcp.local")
            .srv("Bahce._http._tcp.local", "esp32-cam.local", 80)
            .a("esp32-cam.local", "192.168.1.56")
            .txt("Bahce._http._tcp.local", listOf("md=ESP32-CAM", "path=/"))
            .build()
        val records = DnsCodec.parseRecords(packet)
        assertEquals(4, records.size)
        val srv = records.filterIsInstance<DnsCodec.SrvRecord>().single()
        assertEquals("esp32-cam.local", srv.target)
        assertEquals(80, srv.port)
        assertEquals("192.168.1.56", Ipv4.format(records.filterIsInstance<DnsCodec.ARecord>().single().address))
        assertEquals("ESP32-CAM", records.filterIsInstance<DnsCodec.TxtRecord>().single().entries["md"])
    }

    @Test
    fun dnsParserSurvivesTruncatedAndLoopingPackets() {
        assertTrue(DnsCodec.parseRecords(ByteArray(5)).isEmpty())
        val looping = byteArrayOf(0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4)
        assertTrue(DnsCodec.parseRecords(looping).isEmpty())
    }

    @Test
    fun mdnsAbsorbCollectsServicesNamesAndNewTypes() {
        val info = Mdns.HostInfo()
        val newTypes = Mdns.absorb(
            info,
            listOf(
                DnsCodec.PtrRecord("_services._dns-sd._udp.local", "_custom._tcp.local"),
                DnsCodec.PtrRecord("_googlecast._tcp.local", "Salon TV._googlecast._tcp.local"),
                DnsCodec.PtrRecord("56.1.168.192.in-addr.arpa", "kamera.local"),
                DnsCodec.TxtRecord("Salon TV._googlecast._tcp.local", mapOf("fn" to "Salon TV", "md" to "Chromecast")),
            ),
        )
        assertEquals(listOf("_custom._tcp.local"), newTypes)
        assertEquals(setOf("_googlecast._tcp"), info.services)
        assertEquals(setOf("Salon TV"), info.instances)
        assertEquals(setOf("kamera"), info.hostnames)
        assertEquals("Chromecast", info.txt["md"])
    }

    @Test
    fun netbiosRequestMatchesWireFormatAndResponseParses() {
        val request = NetBios.request(7)
        assertEquals(50, request.size)
        assertEquals(0x20, request[12].toInt())
        assertEquals('C'.code, request[13].toInt()) // '*' = 0x2A -> 'C','K'
        assertEquals('K'.code, request[14].toInt())
        assertEquals(0x21, request[47].toInt())

        val response = netbiosResponse(
            names = listOf(Triple("MASAUSTU", 0x00, 0x0400), Triple("WORKGROUP", 0x00, 0x8400)),
            mac = byteArrayOf(0x3C, 0x7C, 0x3F, 0x11, 0x22, 0x33),
        )
        val status = NetBios.parse(response)!!
        assertEquals("MASAUSTU", status.name)
        assertEquals("WORKGROUP", status.group)
        assertEquals("3C:7C:3F:11:22:33", status.mac)
        assertNull(NetBios.parse(response.copyOf(40)))
    }

    @Test
    fun neighborParsersKeepCompleteEntriesOnly() {
        val arp = """
            IP address       HW type     Flags       HW address            Mask     Device
            192.168.1.1      0x1         0x2         c0:b1:01:0b:66:93     *        wlan0
            192.168.1.77     0x1         0x0         00:00:00:00:00:00     *        wlan0
        """.trimIndent()
        val fromArp = NeighborTable.parseProcArp(arp)
        assertEquals(mapOf(Ipv4.parse("192.168.1.1")!! to "C0:B1:01:0B:66:93"), fromArp)

        val neigh = """
            192.168.1.56 dev wlan0 lladdr ec:fa:bc:01:02:03 STALE
            192.168.1.60 dev wlan0  FAILED
            192.168.1.61 dev wlan0 lladdr 11:22:33:44:55:66 FAILED
        """.trimIndent()
        assertEquals(mapOf(Ipv4.parse("192.168.1.56")!! to "EC:FA:BC:01:02:03"), NeighborTable.parseIpNeigh(neigh))
    }

    @Test
    fun netlinkNeighborDumpParsesReachableAndSkipsFailed() {
        fun neighbor(ip: IntArray, mac: IntArray, state: Int): ByteArray {
            val body = java.nio.ByteBuffer.allocate(12 + 8 + 12).order(java.nio.ByteOrder.nativeOrder())
            body.put(2).put(0).putShort(0).putInt(3).putShort(state.toShort()).put(0).put(1)
            body.putShort(8).putShort(1)
            ip.forEach { body.put(it.toByte()) }
            body.putShort(10).putShort(2)
            mac.forEach { body.put(it.toByte()) }
            body.putShort(0)
            val message = java.nio.ByteBuffer.allocate(16 + body.capacity()).order(java.nio.ByteOrder.nativeOrder())
            message.putInt(16 + body.capacity()).putShort(28).putShort(2).putInt(1).putInt(0).put(body.array())
            return message.array()
        }
        val done = java.nio.ByteBuffer.allocate(20).order(java.nio.ByteOrder.nativeOrder()).putInt(20).putShort(3).putShort(2).array()
        val packet = neighbor(intArrayOf(192, 168, 1, 1), intArrayOf(0xC0, 0xB1, 0x01, 0x0B, 0x66, 0x93), 0x02) +
            neighbor(intArrayOf(192, 168, 1, 77), intArrayOf(0x11, 0x22, 0x33, 0x44, 0x55, 0x66), 0x20) + done
        val chunk = com.umut.agtarayici.net.NetlinkNeighbors.parse(packet, packet.size)
        assertTrue(chunk.done)
        assertEquals(mapOf(Ipv4.parse("192.168.1.1")!! to "C0:B1:01:0B:66:93"), chunk.entries)
    }

    @Test
    fun httpAndSsdpParsing() {
        val response = MiniHttp.parse("HTTP/1.1 200 OK\r\nServer: lighttpd\r\n\r\n<html><title> Modem &amp; Router </title></html>")!!
        assertEquals(200, response.status)
        assertEquals("lighttpd", response.headers["server"])
        assertEquals("Modem & Router", response.title)
        assertNull(MiniHttp.parse("garbage"))

        val ssdp = Ssdp.parseResponse(1, "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/desc.xml\r\nSERVER: Linux UPnP/1.0\r\nST: upnp:rootdevice\r\n\r\n")!!
        assertEquals("http://192.168.1.1:5000/desc.xml", ssdp.location)
        assertEquals("Linux UPnP/1.0", ssdp.server)
        val description = Ssdp.parseDescription(
            "<root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>" +
                "<friendlyName>ZTE Modem</friendlyName><manufacturer>ZTE</manufacturer><modelName>H298A</modelName></device></root>",
        )
        assertEquals("ZTE Modem", description.friendlyName)
        assertEquals("H298A", description.modelName)
    }

    private fun netbiosResponse(names: List<Triple<String, Int, Int>>, mac: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0, 7, 0x84.toByte(), 0, 0, 0, 0, 1, 0, 0, 0, 0))
        out.write(NetBios.request(7).copyOfRange(12, 46))
        out.write(byteArrayOf(0, 0x21, 0, 1, 0, 0, 0, 0))
        val rdata = ByteArrayOutputStream()
        rdata.write(names.size)
        for ((name, suffix, flags) in names) {
            rdata.write(name.padEnd(15, ' ').toByteArray(Charsets.ISO_8859_1))
            rdata.write(suffix)
            rdata.write(flags ushr 8)
            rdata.write(flags and 0xFF)
        }
        rdata.write(mac)
        val body = rdata.toByteArray()
        out.write(body.size ushr 8)
        out.write(body.size and 0xFF)
        out.write(body)
        return out.toByteArray()
    }
}

/** Testler için sıkıştırmasız DNS yanıtı üretir. */
private class DnsResponseBuilder {
    private val records = ByteArrayOutputStream()
    private var count = 0

    fun ptr(name: String, target: String) = record(name, DnsCodec.TYPE_PTR, encodeName(target))
    fun a(name: String, address: String) = record(name, DnsCodec.TYPE_A, Ipv4.parse(address)!!.let { byteArrayOf((it ushr 24).toByte(), (it ushr 16).toByte(), (it ushr 8).toByte(), it.toByte()) })
    fun srv(name: String, target: String, port: Int) = record(name, DnsCodec.TYPE_SRV, byteArrayOf(0, 0, 0, 0, (port ushr 8).toByte(), port.toByte()) + encodeName(target))
    fun txt(name: String, entries: List<String>) = record(name, DnsCodec.TYPE_TXT, entries.flatMap { listOf(it.length.toByte()) + it.toByteArray().toList() }.toByteArray())

    private fun record(name: String, type: Int, data: ByteArray): DnsResponseBuilder {
        records.write(encodeName(name))
        records.write(byteArrayOf((type ushr 8).toByte(), type.toByte(), 0, 1, 0, 0, 0, 120, (data.size ushr 8).toByte(), data.size.toByte()))
        records.write(data)
        count++
        return this
    }

    fun build(): ByteArray = byteArrayOf(0, 0, 0x84.toByte(), 0, 0, 0, 0, count.toByte(), 0, 0, 0, 0) + records.toByteArray()

    private fun encodeName(name: String): ByteArray {
        val out = ByteArrayOutputStream()
        name.split('.').forEach { label ->
            out.write(label.length)
            out.write(label.toByteArray())
        }
        out.write(0)
        return out.toByteArray()
    }
}
