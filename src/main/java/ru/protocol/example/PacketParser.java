package ru.protocol.example;

import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.namednumber.EtherType;

/**
 * Класс для парсинга и анализа сетевых пакетов
 * Предоставляет методы для извлечения информации из Ethernet и IPv4 заголовков
 */
public class PacketParser {

    /**
     * Парсит пакет и извлекает информацию из IPv4 заголовка
     * @param packet пакет для анализа
     */
    public static void parsePacket(Packet packet) {
        // Проверяем, что это Ethernet-пакет
        if (!packet.contains(EthernetPacket.class)) {
            System.out.println("Не Ethernet-пакет");
            return;
        }

        EthernetPacket eth = packet.get(EthernetPacket.class);
        EthernetPacket.EthernetHeader ethHeader = eth.getHeader();

        // Получаем тип пакета (etherType)
        short etherType = ethHeader.getType().value();

        // Проверяем, что это IPv4-пакет (0x0800)
        if (etherType != EtherType.IPV4.value()) {
            System.out.println("Не IPv4-пакет, тип: " + etherType);
            return;
        }

        // Извлекаем IPv4-пакет
        if (!eth.contains(IpV4Packet.class)) {
            System.out.println("Нет IPv4-заголовка");
            return;
        }

        IpV4Packet ipV4 = eth.get(IpV4Packet.class);
        printIPv4Info(ipV4);
    }

    /**
     * Выводит информацию из IPv4 заголовка
     * @param ipV4 IPv4-пакет для анализа
     */
    private static void printIPv4Info(IpV4Packet ipV4) {
        IpV4Packet.IpV4Header ipHeader = ipV4.getHeader();

        System.out.println("IPv4-пакет:");
        System.out.println("  Источник: " + ipHeader.getSrcAddr());
        System.out.println("  Назначение: " + ipHeader.getDstAddr());
        System.out.println("  Протокол: " + ipHeader.getProtocol());
        System.out.println("  TTL: " + ipHeader.getTtl());
    }
}
