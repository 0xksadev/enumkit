"""Small built-in wordlists so enumkit works with zero external data files."""

BROWSER_UA = "enumkit/1.0 (authorized-security-testing)"

COMMON_PORTS: tuple[tuple[int, str], ...] = (
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "dns"),
    (80, "http"),
    (110, "pop3"),
    (111, "rpcbind"),
    (135, "msrpc"),
    (139, "netbios"),
    (143, "imap"),
    (389, "ldap"),
    (443, "https"),
    (445, "smb"),
    (587, "smtp-submission"),
    (636, "ldaps"),
    (873, "rsync"),
    (993, "imaps"),
    (995, "pop3s"),
    (1433, "mssql"),
    (1521, "oracle"),
    (2049, "nfs"),
    (2375, "docker"),
    (2376, "docker-tls"),
    (3000, "dev-http"),
    (3306, "mysql"),
    (3389, "rdp"),
    (5000, "dev-http-alt"),
    (5432, "postgresql"),
    (5672, "amqp"),
    (5900, "vnc"),
    (6379, "redis"),
    (8000, "http-alt"),
    (8080, "http-proxy"),
    (8081, "http-alt"),
    (8443, "https-alt"),
    (8888, "http-alt"),
    (9000, "app-server"),
    (9200, "elasticsearch"),
    (9300, "elasticsearch"),
    (11211, "memcached"),
    (15672, "rabbitmq-mgmt"),
    (27017, "mongodb"),
    (50051, "grpc"),
)

SERVICE_NAMES: dict[int, str] = dict(COMMON_PORTS)
TOP_PORTS: tuple[int, ...] = tuple(port for port, _ in COMMON_PORTS)

SUBDOMAIN_WORDS: tuple[str, ...] = (
    "www", "api", "app", "admin", "portal", "dev", "staging", "stage", "test",
    "qa", "uat", "prod", "internal", "intranet", "vpn", "remote", "mail", "smtp",
    "imap", "webmail", "ns1", "ns2", "dns", "git", "gitlab", "jenkins", "ci",
    "cd", "registry", "docker", "k8s", "grafana", "prometheus", "status",
    "monitor", "metrics", "logs", "cdn", "static", "assets", "media", "files",
    "upload", "uploads", "auth", "sso", "login", "id", "accounts", "billing",
    "pay", "payments", "docs", "wiki", "blog", "support", "help", "m", "mobile",
    "beta", "demo", "sandbox", "db", "database", "redis", "backup", "legacy",
)

DIR_WORDS: tuple[str, ...] = (
    "admin", "administrator", "login", "logout", "signin", "register", "dashboard",
    "api", "api/v1", "graphql", "swagger", "swagger-ui", "openapi.json", "docs",
    "health", "healthz", "status", "metrics", "robots.txt", "sitemap.xml",
    ".well-known/security.txt", ".env", ".git/HEAD", "backup", "backup.zip",
    "backup.sql", "db.sql", "dump.sql", "config.php", "config.json", "server-status",
    "phpinfo.php", "info.php", "test", "debug", "console", "uploads", "files",
    "assets", "static", "images", "old", "dev", "staging", "private", "secret",
    ".DS_Store", "crossdomain.xml", "clientaccesspolicy.xml", "web.config",
)
