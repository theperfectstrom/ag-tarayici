package com.umut.agtarayici

import com.umut.agtarayici.data.History
import com.umut.agtarayici.data.OuiDb
import com.umut.agtarayici.domain.DeviceClassifier
import com.umut.agtarayici.domain.DeviceFacts
import com.umut.agtarayici.domain.DeviceType
import com.umut.agtarayici.domain.UpnpInfo
import com.umut.agtarayici.net.Ipv4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainTest {
    private fun ip(text: String) = Ipv4.parse(text)!!

    @Test
    fun ouiLooksUpVendorsButHidesRandomizedMacs() {
        val db = OuiDb.parse(sequenceOf("C0B101\tzte", "ECFABC\tEspressif", "bozuk satır"))
        assertEquals(2, db.size)
        assertEquals("Espressif", db.vendorOf("EC:FA:BC:01:02:03"))
        assertNull(db.vendorOf("16:85:5F:BA:DB:AA"))
        assertNull(db.vendorOf("00:11:22:33:44:55"))
    }

    @Test
    fun ouiPrefersLongestRegisteredBlock() {
        val db = OuiDb.parse(sequenceOf("2C16BD	Genel Blok", "2C16BD8	Shenzhen elink smart", "70B3D5123	Kucuk Firma"))
        assertEquals("Shenzhen elink smart", db.vendorOf("2C:16:BD:85:90:B3"))
        assertEquals("Genel Blok", db.vendorOf("2C:16:BD:15:90:B3"))
        assertEquals("Kucuk Firma", db.vendorOf("70:B3:D5:12:3F:00"))
    }

    @Test
    fun routerPlaceholderNamesYieldMacButNotDisplayName() {
        assertEquals("24:18:C6:15:B7:EF", com.umut.agtarayici.net.Mac.fromRouterPlaceholder("unknown2418c615b7ef.home"))
        assertNull(com.umut.agtarayici.net.Mac.fromRouterPlaceholder("Redmi-Note-11S.home"))
        val facts = DeviceFacts(ip("192.168.1.250"), reverseDns = "unknown2418c615b7ef.home", vendor = "HUNAN FN-LINK TECHNOLOGY")
        assertEquals("HUNAN FN-LINK TECHNOLOGY", DeviceClassifier.bestName(facts))
        assertEquals(DeviceType.IOT, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.67"), reverseDns = "rockrobo.home")).type)
    }

    @Test
    fun classifierUsesStrongestClue() {
        assertEquals(DeviceType.ROUTER, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.1"), isGateway = true, vendor = "zte")).type)
        assertEquals(DeviceType.IOT, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.252"), vendor = "Espressif")).type)
        assertEquals(
            DeviceType.CAMERA,
            DeviceClassifier.classify(DeviceFacts(ip("192.168.1.56"), vendor = "Espressif", mdnsHostnames = listOf("esp32-cam"))).type,
        )
        assertEquals(DeviceType.TV, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.30"), mdnsServices = listOf("_googlecast._tcp"))).type)
        assertEquals(DeviceType.CAMERA, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.57"), vendor = "Espressif", openPorts = setOf(80, 81))).type)
        assertEquals(DeviceType.PRINTER, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.31"), openPorts = setOf(9100))).type)
        assertEquals(DeviceType.COMPUTER, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.32"), netbiosName = "MASAUSTU")).type)
        assertEquals(DeviceType.PHONE, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.33"), mac = "16:85:5F:BA:DB:AA", randomizedMac = true)).type)
        assertEquals(DeviceType.UNKNOWN, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.34"))).type)
        assertEquals(DeviceType.ROUTER, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.21"), reverseDns = "ap.home", vendor = "Routerboard.com")).type)
    }

    @Test
    fun shortWordsMatchOnlyWholeWords() {
        assertEquals(DeviceType.TV, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.40"), reverseDns = "salon-tv.home")).type)
        assertEquals(DeviceType.UNKNOWN, DeviceClassifier.classify(DeviceFacts(ip("192.168.1.41"), reverseDns = "gtvbox.home")).type)
    }

    @Test
    fun bestNamePrefersFriendlyNamesOverAddresses() {
        val facts = DeviceFacts(
            ip("192.168.1.30"),
            mdnsHostnames = listOf("abc123"),
            upnp = UpnpInfo("Salon TV", null, null, null, null, null),
        )
        assertEquals("Salon TV", DeviceClassifier.bestName(facts))
        assertEquals("Modem", DeviceClassifier.bestName(DeviceFacts(ip("192.168.1.1"), isGateway = true)))
        assertEquals("192.168.1.9", DeviceClassifier.bestName(DeviceFacts(ip("192.168.1.9"))))
        assertEquals("Bu telefon (Xiaomi M2101K6G)", DeviceClassifier.bestName(DeviceFacts(ip("192.168.1.42"), isSelf = true, selfModel = "Xiaomi M2101K6G")))
    }

    @Test
    fun historyFlagsNewDevicesOnlyAfterFirstScan() {
        val router = DeviceClassifier.classify(DeviceFacts(ip("192.168.1.1"), mac = "C0:B1:01:0B:66:93", isGateway = true))
        val first = History.merge(emptyList(), listOf(router), now = 1000)
        assertTrue(first.newKeys.isEmpty())

        val stranger = DeviceClassifier.classify(DeviceFacts(ip("192.168.1.99"), netbiosName = "YABANCI"))
        val second = History.merge(first.known, listOf(router, stranger), now = 2000)
        assertEquals(setOf("nb:yabanci"), second.newKeys)
        assertEquals(1000, second.known.first { it.key == "mac:C0:B1:01:0B:66:93" }.firstSeen)

        val third = History.merge(second.known, listOf(router), now = 3000)
        assertEquals(listOf("nb:yabanci"), third.offline.map { it.key })
        assertTrue(third.newKeys.isEmpty())
    }

    @Test
    fun historyMatchesDeviceByAnyKnownAliasAcrossAddressChanges() {
        val phone = DeviceClassifier.classify(DeviceFacts(ip("192.168.1.20"), mdnsHostnames = listOf("Redmi"), reverseDns = "redmi-note.home"))
        val first = History.merge(emptyList(), listOf(phone), now = 1)
        // Sonraki taramada mDNS yanıt vermedi ve DHCP yeni adres verdi; modem adı yine eşleşir.
        val moved = DeviceClassifier.classify(DeviceFacts(ip("192.168.1.21"), reverseDns = "redmi-note.home"))
        val second = History.merge(first.known, listOf(moved), now = 2)
        assertTrue(second.newKeys.isEmpty())
        assertEquals(1, second.known.size)
    }

    @Test
    fun historyNeverGivesTwoDevicesTheSameKey() {
        val twinA = DeviceClassifier.classify(DeviceFacts(ip("192.168.1.50"), upnp = UpnpInfo("Kamera", null, null, null, null, null)))
        val twinB = DeviceClassifier.classify(DeviceFacts(ip("192.168.1.51"), upnp = UpnpInfo("Kamera", null, null, null, null, null)))
        val merged = History.merge(emptyList(), listOf(twinA, twinB), now = 1)
        assertEquals(2, merged.keyByIp.values.toSet().size)
        assertEquals(2, merged.known.size)
    }

    @Test
    fun labelIsTrimmedAndBlankClears() {
        val router = DeviceClassifier.classify(DeviceFacts(ip("192.168.1.1"), mac = "C0:B1:01:0B:66:93", isGateway = true))
        val known = History.merge(emptyList(), listOf(router), now = 1).known
        assertEquals("Ev modemi", History.withLabel(known, "mac:C0:B1:01:0B:66:93", "  Ev modemi ").single().label)
        assertNull(History.withLabel(known, "mac:C0:B1:01:0B:66:93", "   ").single().label)
    }
}
