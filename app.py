"""
MO-IT142 Security Script Programming
Basic Network Port Scanner - Web Application
Flask-based web interface for network port scanning
"""

from flask import Flask, render_template, request, jsonify, Response
import socket
import json
import time
from threading import Thread, Event

app = Flask(__name__)

# Global dictionary to store scan progress for each session
scan_sessions = {}


class PortScanner:
    """Port scanning logic class"""
    
    def __init__(self):
        self.stop_event = Event()
    
    def validate_inputs(self, host, start_port, end_port):
        """
        Validate user inputs for hostname and port range.
        Returns tuple: (success: bool, error_message: str)
        """
        # Validate hostname
        if not host or not host.strip():
            return False, "Please enter a valid IP address or hostname."
        
        # Validate ports are integers
        try:
            start_port = int(start_port)
            end_port = int(end_port)
        except (ValueError, TypeError):
            return False, "Port values must be integers."
        
        # Validate port range
        if start_port < 1 or end_port < 1 or start_port > 65535 or end_port > 65535:
            return False, "Ports must be within 1-65535."
        
        if start_port >= end_port:
            return False, "Starting port must be less than ending port."
        
        return True, ""
    
    def resolve_hostname(self, host):
        """
        Resolve hostname to IP address.
        Returns tuple: (success: bool, ip_address: str, error_message: str)
        """
        try:
            ip_address = socket.gethostbyname(host)
            return True, ip_address, ""
        except socket.gaierror:
            return False, None, "Could not resolve hostname. Please check the address."
        except Exception as e:
            return False, None, str(e)
    
    def scan_port(self, host, port, timeout=0.5):
        """
        Scan a single port on the specified host.
        Returns True if port is open, False if closed.
        """
        try:
            # Create a socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            
            # Attempt connection using connect_ex
            result = sock.connect_ex((host, port))
            sock.close()
            
            # Return True if port is open (result == 0)
            return result == 0
        except socket.error:
            return False
        except Exception:
            return False
    
    def perform_scan(self, host, start_port, end_port, session_id):
        """
        Perform the port scan on the specified range.
        Yields results as they become available.
        """
        # Resolve hostname to IP
        success, ip_address, error_msg = self.resolve_hostname(host)
        if not success:
            yield {
                'type': 'error',
                'message': f"Error: {error_msg}"
            }
            return
        
        # Send initial info
        yield {
            'type': 'info',
            'message': f'Scanning host: {host}'
        }
        
        if host != ip_address:
            yield {
                'type': 'info',
                'message': f'Resolved to IP: {ip_address}'
            }
        
        yield {
            'type': 'info',
            'message': f'Port range: {start_port}-{end_port}'
        }
        
        yield {
            'type': 'separator',
            'message': '-' * 50
        }
        
        # Scan each port in the range
        open_ports = []
        closed_ports = []
        total_ports = end_port - start_port + 1
        
        for port in range(start_port, end_port + 1):
            # Check if scan should be stopped
            if session_id in scan_sessions and scan_sessions[session_id].get('stop', False):
                yield {
                    'type': 'error',
                    'message': 'Scan cancelled by user.'
                }
                break
            
            # Scan the port
            is_open = self.scan_port(ip_address, port)
            
            # Send result
            if is_open:
                yield {
                    'type': 'open',
                    'port': port,
                    'message': f'Port {port}: OPEN'
                }
                open_ports.append(port)
            else:
                yield {
                    'type': 'closed',
                    'port': port,
                    'message': f'Port {port}: CLOSED'
                }
                closed_ports.append(port)
            
            # Update progress
            progress = int((port - start_port + 1) / total_ports * 100)
            yield {
                'type': 'progress',
                'progress': progress,
                'current_port': port
            }
        
        # Send completion message
        if session_id not in scan_sessions or not scan_sessions[session_id].get('stop', False):
            yield {
                'type': 'separator',
                'message': '-' * 50
            }
            
            yield {
                'type': 'complete',
                'message': 'Scan complete.',
                'summary': {
                    'total': len(open_ports) + len(closed_ports),
                    'open': len(open_ports),
                    'closed': len(closed_ports)
                }
            }


# Initialize scanner
scanner = PortScanner()


@app.route('/')
def index():
    """Render the main page"""
    return render_template('index.html')


@app.route('/validate', methods=['POST'])
def validate():
    """Validate user inputs before scanning"""
    data = request.get_json()
    host = data.get('host', '').strip()
    start_port = data.get('start_port', '')
    end_port = data.get('end_port', '')
    
    # Validate inputs
    success, error_msg = scanner.validate_inputs(host, start_port, end_port)
    
    if not success:
        return jsonify({
            'valid': False,
            'error': f"Error: {error_msg}"
        })
    
    return jsonify({
        'valid': True
    })


@app.route('/scan', methods=['POST'])
def scan():
    """Start a port scan and stream results"""
    data = request.get_json()
    host = data.get('host', '').strip()
    start_port = int(data.get('start_port', 0))
    end_port = int(data.get('end_port', 0))
    session_id = data.get('session_id', str(time.time()))
    
    # Validate inputs
    success, error_msg = scanner.validate_inputs(host, start_port, end_port)
    if not success:
        return jsonify({
            'success': False,
            'error': f"Error: {error_msg}"
        })
    
    # Initialize session
    scan_sessions[session_id] = {'stop': False}
    
    def generate():
        """Generator function for streaming results"""
        for result in scanner.perform_scan(host, start_port, end_port, session_id):
            yield f"data: {json.dumps(result)}\n\n"
        
        # Clean up session
        if session_id in scan_sessions:
            del scan_sessions[session_id]
    
    return Response(generate(), mimetype='text/event-stream')


@app.route('/stop', methods=['POST'])
def stop_scan():
    """Stop an ongoing scan"""
    data = request.get_json()
    session_id = data.get('session_id', '')
    
    if session_id in scan_sessions:
        scan_sessions[session_id]['stop'] = True
        return jsonify({'success': True})
    
    return jsonify({'success': False})


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5001)