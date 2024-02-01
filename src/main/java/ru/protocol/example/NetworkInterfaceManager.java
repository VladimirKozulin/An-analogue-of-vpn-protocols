package ru.protocol.example;

import org.pcap4j.core.*;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.namednumber.EtherType;

import java.io.EOFException;
import java.util.List;
import java.util.concurrent.TimeoutException;

/**
 * Класс для управления сетевыми интерфейсами
 * Предоставляет методы для получения списка интерфейсов и открытия интерфейса для захвата пакетов
 */
public class NetworkInterfaceManager {

    /**
     * Выводит список всех доступных сетевых интерфейсов в системе
     * Использует Pcaps.findAllDevs() для получения списка устройств
     */
    public static void listInterfaces() throws PcapNativeException {
        List<PcapNetworkInterface> interfaces = Pcaps.findAllDevs();

        System.out.println("Доступные сетевые интерфейсы:");
        for (PcapNetworkInterface iface : interfaces) {
            System.out.println("Имя: " + iface.getName());
            System.out.println("  Описание: " + iface.getDescription());

            // Получаем MAC-адрес (первый элемент в списке)
            if (!iface.getLinkLayerAddresses().isEmpty()) {
                byte[] mac = iface.getLinkLayerAddresses().get(0).getAddress();
                System.out.println("  MAC-адрес: " + bytesToHex(mac));
            } else {
                System.out.println("  MAC-адрес: недоступен");
            }

            System.out.println("  IP-адреса:");
            iface.getAddresses().forEach(addr -> {
                System.out.println("    " + addr.getAddress().getHostAddress() +
                        " / " + addr.getNetmask());
            });

            System.out.println();
        }
    }

    /**
     * Открывает указанный сетевой интерфейс в promiscuous режиме
     * @param interfaceName имя интерфейса (например, "eth0")
     * @return PcapHandle для работы с пакетами
     * @throws PcapNativeException если интерфейс не найден или не может быть открыт
     * @throws NotOpenException если handle не может быть открыт
     * @throws EOFException если достигнут конец файла при захвате пакета
     * @throws TimeoutException если истекло время ожидания пакета
     */
    public static PcapHandle openInterface(String interfaceName) 
            throws PcapNativeException, NotOpenException, EOFException, TimeoutException {
        
        List<PcapNetworkInterface> interfaces = Pcaps.findAllDevs();
        PcapNetworkInterface nif = null;

        // Ищем нужный интерфейс по имени
        for (PcapNetworkInterface iface : interfaces) {
            if (iface.getName().equals(interfaceName)) {
                nif = iface;
                break;
            }
        }

        if (nif == null) {
            throw new PcapNativeException("Интерфейс " + interfaceName + " не найден");
        }

        System.out.println("Открываем интерфейс: " + nif.getName());

        // Параметры открытия:
        // - snapLen: 65536 байт (макс. размер пакета)
        // - promiscuous: true (режим прослушивания всех пакетов)
        // - timeout: 10 мс (время ожидания пакета)
        PcapHandle handle = nif.openLive(65536, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 10);

        System.out.println("Интерфейс открыт успешно!");
        return handle;
    }

    /**
     * Преобразует массив байт в строку MAC-адреса (формат XX:XX:XX:XX:XX:XX)
     */
    private static String bytesToHex(byte[] bytes) {
        if (bytes == null) return "null";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(":");
            sb.append(String.format("%02X", bytes[i]));
        }
        return sb.toString();
    }
}
