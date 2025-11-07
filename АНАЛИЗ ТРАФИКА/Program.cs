using PacketDotNet;
using SharpPcap;
using System;
using System.Collections.Generic;

namespace GEI
{
    class Program
    {
        private static int tcpPacketCount = 0;
        private static int udpPacketCount = 0;
        private static Dictionary<string, int> ipAddresses = new Dictionary<string, int>();

        static void Main(string[] args)
        {
            // Получаем список доступных устройств
            var devices = CaptureDeviceList.Instance;

            if (devices.Count < 1)
            {
                Console.WriteLine("Нет доступных сетевых устройств. Убедитесь, что установлен Npcap и приложение запущено от имени администратора.");
                return;
            }

            // Выводим список устройств для выбора
            Console.WriteLine("Доступные сетевые устройства:");
            for (int i = 0; i < devices.Count; i++)
            {
                Console.WriteLine($"{i}: {devices[i].Name} - {devices[i].Description}");
            }

            // Запрашиваем выбор устройства у пользователя
            Console.Write("Выберите индекс устройства (например, 0 для первого): ");
            if (!int.TryParse(Console.ReadLine(), out int deviceIndex) || deviceIndex < 0 || deviceIndex >= devices.Count)
            {
                Console.WriteLine("Неверный индекс. Выход.");
                return;
            }

            // Выбираем устройство
            var device = devices[deviceIndex];
            Console.WriteLine($"Выбрано устройство: {device.Name}");

            try
            {
                // Открываем устройство
                device.Open(DeviceModes.Promiscuous, 1000);

                // Подписываемся на событие
                device.OnPacketArrival += Device_OnPacketArrival;

                // Запускаем захват
                device.StartCapture();

                Console.WriteLine("Захват пакетов запущен. Нажмите любую клавишу для завершения...");
                Console.ReadKey();

                // Останавливаем захват
                device.StopCapture();
                device.Close();

                // Выводим статистику
                PrintStatistics();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка при захвате: {ex.Message}");
            }
        }

        private static void Device_OnPacketArrival(object sender, PacketCapture e)
        {
            var rawPacket = e.GetPacket();
            var packet = Packet.ParsePacket(rawPacket.LinkLayerType, rawPacket.Data);
            var ipPacket = packet.Extract<IPPacket>();  

            if (ipPacket != null)
            {
                string srcIp = ipPacket.SourceAddress.ToString();
                string dstIp = ipPacket.DestinationAddress.ToString();

                // Обновляем счетчики IP
                IncrementIpCount(srcIp);
                IncrementIpCount(dstIp);

                // Подсчет TCP/UDP
                var tcpPacket = packet.Extract<TcpPacket>();
                if (tcpPacket != null)
                {
                    tcpPacketCount++;
                }

                var udpPacket = packet.Extract<UdpPacket>();
                if (udpPacket != null)
                {
                    udpPacketCount++;
                }
            }
        }

        private static void IncrementIpCount(string ip)
        {
            if (ipAddresses.ContainsKey(ip))
            {
                ipAddresses[ip]++;
            }
            else
            {
                ipAddresses[ip] = 1;
            }
        }

        private static void PrintStatistics()
        {
            Console.WriteLine("\n--- Статистика захвата ---");
            Console.WriteLine($"Общее число TCP пакетов: {tcpPacketCount}");
            Console.WriteLine($"Общее число UDP пакетов: {udpPacketCount}");

            Console.WriteLine("\nIP-адреса и количество пакетов:");
            foreach (var entry in ipAddresses)
            {
                Console.WriteLine($"{entry.Key}: {entry.Value} пакетов");
            }
        }
    }
}
