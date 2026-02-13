package ru.protocol.example;

import org.pcap4j.core.*;
import org.pcap4j.packet.Packet;

import java.io.EOFException;
import java.util.concurrent.TimeoutException;

/**
 * Главный класс приложения
 * Точка входа для запуска сервера захвата пакетов
 */
public class TunnelServer {

    public static void main(String[] args) {
        try {
            // Сначала выводим список доступных интерфейсов
            NetworkInterfaceManager.listInterfaces();

            // Открываем интерфейс eth0 для захвата пакетов
            PcapHandle handle = NetworkInterfaceManager.openInterface("eth0");

            try {
                // Захват одного пакета
                Packet packet = handle.getNextPacket();
                System.out.println("Получен пакет:");
                PacketParser.parsePacket(packet);
            } finally {
                // Всегда закрываем handle при завершении
                handle.close();
            }

        } catch (PcapNativeException | EOFException | TimeoutException e) {
            System.err.println("Ошибка при работе с интерфейсами: " + e.getMessage());
            e.printStackTrace();
        } catch (NotOpenException e) {
            System.err.println("Handle не открыт: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
