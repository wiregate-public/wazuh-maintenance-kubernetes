from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
import time
import os
from agents_cleanup import agents_cleanup

class HealthCheckHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/health':
            self.log_message = lambda format, *args: None
            self.send_response(200)
            self.send_header('Content-type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'OK\n')

def start_web_server():
    server_address = ('', 8080)
    httpd = HTTPServer(server_address, HealthCheckHandler)
    print("Web server started on port 8080...", flush=True)
    httpd.serve_forever()

def run_agents_cleanup(wazuh_url, username, password, threshold_seconds):
    while True:
        try:
            agents_cleanup(wazuh_url, username, password, threshold_seconds)
        except Exception as e:
            print(f"An error occurred: {e}", flush=True)
        time.sleep(threshold_seconds)

if __name__ == '__main__':
    wazuh_url = os.getenv('WAZUH_URL', 'https://localhost:55000')
    username = os.getenv('WAZUH_USERNAME', 'wazuh-wui')
    password = os.getenv('WAZUH_PASSWORD', 'password')
    threshold_seconds = int(os.getenv('THRESHOLD_SECONDS', 3600))

    web_server_thread = threading.Thread(target=start_web_server)
    web_server_thread.daemon = True
    web_server_thread.start()

    run_agents_cleanup(wazuh_url, username, password, threshold_seconds)
