EXPLANATIONS = {
    "port_scan": {
        "title": "Port Scan",
        "severity": "high",
        "description": (
            "Злоумышленник отправляет SYN-пакеты на множество портов цели. "
            "Ответ SYN+ACK означает, что порт открыт; RST — закрыт. "
            "Такой паттерн характерен для утилит nmap, masscan, zmap. "
            "Является стандартной разведкой (reconnaissance) перед атакой."
        ),
    },
    "brute_force": {
        "title": "Brute Force",
        "severity": "high",
        "description": (
            "Множественные попытки подключения к сервису с разных паролей за короткое время. "
            "Злоумышленник перебирает учётные данные для получения доступа к серверу. "
            "Чаще всего атакуются SSH (порт 22), FTP (21), RDP (3389), HTTP Basic Auth."
        ),
    },
    "web_sqli": {
        "title": "SQL Injection",
        "severity": "critical",
        "description": (
            "В HTTP-запросе обнаружены типичные SQLi-паттерны: UNION, OR 1=1, "
            "закрытие кавычек и т.д. Атакующий пытается внедрить SQL-код в параметры "
            "запроса, чтобы получить несанкционированный доступ к базе данных."
        ),
    },
    "web_xss": {
        "title": "Cross-Site Scripting (XSS)",
        "severity": "high",
        "description": (
            "В HTTP-запросе обнаружены XSS-попытки: внедрение <script>, onerror, "
            "javascript: и т.д. Атакующий пытается внедрить JS-код, который выполнится "
            "в браузере жертвы для кражи cookie, перенаправления или фишинга."
        ),
    },
    "web_lfi": {
        "title": "Local File Inclusion (LFI)",
        "severity": "high",
        "description": (
            "В HTTP-запросе обнаружены path traversal-паттерны: ../, /etc/passwd, "
            "windows/win.ini. Атакующий пытается читать произвольные файлы на сервере "
            "через уязвимость в обработке путей."
        ),
    },
    "dns_exfil": {
        "title": "DNS Exfiltration",
        "severity": "medium",
        "description": (
            "Обнаружен подозрительно длинный DNS-запрос. Атакующие используют DNS "
            "для передачи данных: данные кодируются в поддомене (например, "
            "ZGF0YQ==.attacker.com). Такой трафик сложно блокировать, так как DNS "
            "часто разрешён в корпоративных сетях."
        ),
    },
    "arp_spoof": {
        "title": "ARP Spoofing",
        "severity": "high",
        "description": (
            "Обнаружен ARP-ответ без соответствующего ARP-запроса. "
            "Злоумышленник отправляет поддельные ARP-пакеты, чтобы "
            "перенаправить трафик жертвы через свою машину (Man-in-the-Middle). "
            "Используется для перехвата паролей и сессий."
        ),
    },
    "icmp_flood": {
        "title": "ICMP Flood",
        "severity": "high",
        "description": (
            "Обнаружена ICMP-флуд атака: тысячи ICMP-пакетов за короткое время "
            "с минимальными интервалами (<0.03с). Атакующий отправляет ping-запросы, "
            "чтобы перегрузить цель и вызвать отказ в обслуживании (DoS). "
            "Характерно для утилит hping3, ping flood."
        ),
    },
    "icmp_anomaly": {
        "title": "ICMP Traffic Anomaly",
        "severity": "medium",
        "description": (
            "Аномальный всплеск ICMP-активности с последующим плато. "
            "Резкий скачок нагрузки может указывать на начало ICMP-флуда, "
            "а продолжительное плато — на фоновую DoS-атаку или сканирование сети."
        ),
    },
    "ssh_scan": {
        "title": "SSH Script Scan (nmap)",
        "severity": "high",
        "description": (
            "Множественные SSH-баннеры (SSH-2.0-...) от одного источника "
            "за короткое время. Прямая сигнатура nmap --script ssh*, "
            "используется для определения версии SSH и сбора информации о сервере."
        ),
    },
    "tls_rdp": {
        "title": "TLS over RDP (3389)",
        "severity": "medium",
        "description": (
            "TLS Client Handshake на порту 3389 (RDP). "
            "Свидетельствует о попытке подключения к удалённому рабочему столу "
            "по зашифрованному протоколу. Может быть как легитимным подключением, "
            "так и частью атаки на RDP."
        ),
    },
    "icmp_tunnel": {
        "title": "ICMP Tunnel (Hans)",
        "severity": "high",
        "description": (
            "Обнаружена строка 'yhans' в ICMP-пакете — сигнатура утилиты Hans, "
            "предназначенной для обхода межсетевых экранов через ICMP-туннелирование. "
            "Позволяет проксировать любой трафик (HTTP, SSH, DNS) поверх ICMP."
        ),
    },
    "icmp_large_payload": {
        "title": "ICMP Large Payload",
        "severity": "medium",
        "description": (
            "ICMP-пакеты с размером payload > 100 байт. "
            "Стандартный ping отправляет 32-56 байт данных. "
            "Большие payload-ы характерны для туннелирующего трафика."
        ),
    },
    "icmp_long_session": {
        "title": "ICMP Long Session",
        "severity": "medium",
        "description": (
            "Длительная ICMP-сессия с одним идентификатором: "
            "множество пакетов на протяжении более 30 секунд. "
            "Поддерживаемое ICMP-соединение — признак активного туннеля."
        ),
    },
    "icmp_to_udp": {
        "title": "ICMP → UDP (Tunnel Active)",
        "severity": "high",
        "description": (
            "После ICMP-активности начался UDP-трафик между теми же узлами. "
            "Характерный паттерн: туннель активирован через ICMP, "
            "после чего начинается проксированный трафик (обычно UDP/443)."
        ),
    },
    "arp_spoof_mac": {
        "title": "ARP Spoofing (MAC clash)",
        "severity": "high",
        "description": (
            "Несколько разных IP-адресов привязаны к одному MAC-адресу. "
            "Злоумышленник подменяет ARP-таблицы, заставляя трафик "
            "на разные IP проходить через его машину (Man-in-the-Middle)."
        ),
    },
    "tcp_rst_flood": {
        "title": "Mass TCP RST Flood",
        "severity": "high",
        "description": (
            "Массовые TCP RST-пакеты на порт 443 от множества внешних IP. "
            "Атакующий принудительно обрывает HTTPS-соединения, "
            "что может быть частью DoS-атаки или попыткой деградации сервиса."
        ),
    },
    "dns_null_type": {
        "title": "DNS NULL Type (iodine)",
        "severity": "high",
        "description": (
            "DNS-запросы с типом NULL (qtype=10) — нестандартный тип, "
            "не используемый обычными DNS-клиентами. Применяется в утилитах "
            "туннелирования (iodine) для обхода фильтрации через DNS."
        ),
    },
    "dns_dga": {
        "title": "DGA (Domain Generation Algorithm)",
        "severity": "high",
        "description": (
            "Обнаружены DNS-запросы к псевдослучайным доменам с высокой энтропией. "
            "Характерно для DGA-ботнетов (Conficker, Locky, etc.), "
            "которые генерируют случайные имена для поиска C&C-сервера."
        ),
    },
    "ntp_ddos": {
        "title": "NTP Amplification Scan",
        "severity": "high",
        "description": (
            "Частые NTP-запросы (port 123) от одного источника. "
            "Может быть разведкой перед NTP amplification DDoS-атакой: "
            "злоумышленник ищет уязвимые NTP-серверы для усиления трафика."
        ),
    },
}
