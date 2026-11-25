import socket
import datetime
import requests

hostfile = "targets.txt"
portfile = "ports.txt"

def load_host(hostfile):
    host = []
    try:
        file = open(hostfile, "r", encoding="utf-8")
        for line in file:
            line = line.strip()
            if line == "127.0.0.1":
                host.append(line)
            elif line == "127.0.0.2":
                host.append(line)
            elif line == "localhost":
                host.append(line)
            else:
                print("NOT LOCAL!")
                pass
    except FileNotFoundError:
        print("Targeted file not found...")
    return host
    
def load_port(portfile):
    valid = []
    invalid = []
    try:
        file = open(portfile, "r", encoding="utf-8")
        text = file.read()
    except FileNotFoundError:
        print("Port file not found.")
        return valid, invalid
    for item in text.split():
        try:
            port = int(item)
            if port <= 0 or port >= 65536:
                invalid.append(item)
            else:
                valid.append(port)
        except ValueError:
            invalid.append(item)
    file.close()
    return valid, invalid  

def tcp_check(host, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        result = sock.connect_ex((host, port))
        if result == 0:
            return "OPEN"
        else:
            return "CLOSED"
    except OSError as error:
        print(f"Could not check {host}:{port} - {error}")
        return "ERROR"
    finally:
        sock.close()


def banner_collection(host, port):
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            sock.settimeout(5)
            banner = sock.recv(1000)
        if banner: 
            return banner.decode("utf-8", errors="replace").strip()
        else:
            return "Connected, but the service did not send a banner"
    except socket.timeout:
        print(f"No banner from {host}:{port} was received. The service didn't speak first.")
        return ""
    except (ConnectionRefusedError, OSError, ValueError) as error:
        print("Unable to retrieve a banner:", error)
        
def http_checker(host, port):
    try:
        url = f"http://{host}:{port}/"
        response = requests.get(url, timeout=10, allow_redirects=False)
        return {
            "status": response.status_code,
            "content_type": response.headers.get("Content-Type", "unknown"),
        }
    except requests.exceptions.RequestException:
        return None
    
def scan_port(host, port):
    result = {"host": host, "port": port, "state": tcp_check(host, port),
              "banner": "", "http": None}
    if result["state"] == "OPEN":
        result["banner"] = banner_collection(host, port) or ""
        result["http"] = http_checker(host, port)
    result["finding"] = port_findings(result)
    return result
        
def port_findings(result):
    if result["state"] == "CLOSED":
        return "Closed; No services."
    if result["state"] == "ERROR":
        return "Unable to check this port."
    if result["http"]:
        return "Open HTTP service..."
    if result["banner"]:
        return "Open service that identifies itself. Confirm it is intended."
    return "Open port without banner."

def summarise(results):
    open_ports = 0
    closed_ports = 0
    errors = 0
    for r in results:
        if r["state"] == "OPEN":
            open_ports += 1
        elif r["state"] == "CLOSED":
            closed_ports += 1
        elif r["state"] == "ERROR":
            errors += 1
    return {"total": len(results), "open": open_ports,
            "closed": closed_ports, "errors": errors}

def build_report(results, summary, invalid):
    lines = [
        "LOCAL NETWORK EXPOSURE REPORT",
        "",
        f"Programme ran on: {datetime.datetime.now()}",
        "",
        f"Ports checked: {summary['total']}", f"Ports open: {summary['open']}",
        f"Ports closed: {summary['closed']}",  f"Errors: {summary['errors']}",
        "",
    ]
    for r in results:
        lines.append(f"{r['host']}:{r['port']}  {r['state']}")
        if r["banner"]:
            lines.append(f"Banner: {r['banner']}")
        if r["http"]:
            lines.append(f"HTTP: {r['http']['status']} ({r['http']['content_type']})")           
        lines.append(f"{r['finding']}")
    if invalid:
        lines.append("")
        lines.append("Invalid port entries skipped: " + ", ".join(invalid))
    lines.append("")
    lines.append("An open port means a specific service is accepting TCP connections. "
                 "It is not automatically a vulnerability, and risk depends on what "
                 "the service is, how it is configured, and who can reach it.")
    return "\n".join(lines)
          
def save_txt(text, path="report.txt"):
    with open(path, "w", encoding="utf-8") as file:
        file.write(text)

          
def main():
    targets = load_host(hostfile)
    ports, invalid = load_port(portfile)
    if not targets or not ports:
        print("Nothing to scan. Check targets.txt and ports.txt.")
        return
    all_results = []
    for host in targets:
        for port in ports:
            all_results.append(scan_port(host, port))
    
    summary = summarise(all_results)
    report = build_report(all_results, summary, invalid)
    print(report)
    save_txt(report)
    
if __name__ == "__main__":
    main()

