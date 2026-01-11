import socket
import threading
import netifaces


class UDPDiscoverServer(threading.Thread):
    def __init__(self, server_port: int, upd_broadcast_port: int, logger):
        """
        UDP Discovery Server for automatic client discovery
        :param server_port: Main server port
        :param upd_broadcast_port: UDP broadcast port
        :param logger: Logger object
        """
        super().__init__(daemon=True)

        self.logger = logger
        self._thread_running = True

        self._server_port = server_port
        self._udp_broadcast_port = upd_broadcast_port

    def run(self) -> None:
        """
        Thread run method
        :return: None
        """
        self._run_discovery_server()

    def stop(self) -> None:
        """
        Stop the thread
        :return: None
        """
        self._thread_running = False
        
    @staticmethod
    def _get_active_network_interfaces() -> tuple:
        """
        Get information about active network interface
        :return: Interface information or None
        """
        interfaces = netifaces.interfaces()
        for iface in interfaces:
            if iface == 'lo':
                continue
            addrs = netifaces.ifaddresses(iface)
            if netifaces.AF_INET in addrs:
                ip_info = addrs[netifaces.AF_INET][0]
                if 'addr' in ip_info and ip_info['addr'] != '127.0.0.1':
                    if 'Virtual' not in iface:
                        return iface, ip_info

        return None, None

    def _run_discovery_server(self) -> None:
        """
        Main method that launches the UDPDiscover server
        :return: None
        """
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.settimeout(1)
            sock.bind(('', self._udp_broadcast_port))

            self.logger.log(f"@Udp Discover@ UDP Discover Server listining on port {self._udp_broadcast_port}", "SYSTEM")

            while True:
                try:
                    recv_data, adress = sock.recvfrom(1024)

                    self.logger.log(
                        f"@Udp Discover@ UDP Dicovery Request from {adress}",
                        "SYSTEM",
                        end_with_newline=False
                    )

                    if recv_data.decode().strip() == ("f2722cbd394d8ac33c77c664981e5f8f03dfdc9602ac616739f135853037a8c1"
                                                      "5ece21fd28ea"):
                        interface, ip_info = self._get_active_network_interfaces()
                        if interface and ip_info:
                            ip_adress = ip_info['addr']
                            response = (f"aa8ca44db1e88267420d883248daed8e0c3c256a6308ac7f8a8092417973ea8691c8da79239cc"
                                        f"3eb27c3b6e431560957835a254418|{ip_adress}|{self._server_port}")
                        else:
                            response = (f"aa8ca44db1e88267420d883248daed8e0c3c256a6308ac7f8a8092417973ea8691c8da79239cc"
                                        f"3eb27c3b6e431560957835a254418|'localhost'|{self._server_port}")

                        sock.sendto(response.encode(), adress)
                        self.logger.log(
                            f"@Udp Discover@ UDP Discovery Response sent to [Addr: {adress}]",
                            "SYSTEM",
                            end_with_newline=True
                        )

                except socket.timeout:
                    continue
                except Exception as exc:
                    self.logger.log(f"@Udp Discover@ Error: {exc}", "SYSTEM")
                finally:
                    if self._thread_running is False:
                        break