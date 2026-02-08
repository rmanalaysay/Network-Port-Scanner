/**
 * Network Port Scanner - Client-side JavaScript
 * MO-IT142 Security Script Programming
 */

// Global variables
let eventSource = null;
let sessionId = null;
let isScanning = false;

// DOM Elements
const scanBtn = document.getElementById('scanBtn');
const stopBtn = document.getElementById('stopBtn');
const clearBtn = document.getElementById('clearBtn');
const resultsContainer = document.getElementById('results');
const progressCard = document.getElementById('progressCard');
const progressBar = document.getElementById('progressBar');
const progressText = document.getElementById('progressText');
const progressInfo = document.getElementById('progressInfo');
const statsCard = document.getElementById('statsCard');

// Statistics tracking
let stats = {
    total: 0,
    open: 0,
    closed: 0
};

/**
 * Start the port scan
 */
async function startScan() {
    // Get input values
    const host = document.getElementById('host').value.trim();
    const startPort = document.getElementById('startPort').value;
    const endPort = document.getElementById('endPort').value;
    
    // Validate inputs first
    const validation = await validateInputs(host, startPort, endPort);
    if (!validation.valid) {
        displayError(validation.error);
        return;
    }
    
    // Clear previous results
    clearResults();
    
    // Update UI state
    isScanning = true;
    scanBtn.disabled = true;
    stopBtn.disabled = false;
    clearBtn.disabled = true;
    
    // Show progress card
    progressCard.style.display = 'block';
    progressBar.style.width = '0%';
    progressText.textContent = '0%';
    progressInfo.textContent = 'Initializing scan...';
    
    // Hide stats card
    statsCard.style.display = 'none';
    
    // Reset statistics
    stats = { total: 0, open: 0, closed: 0 };
    
    // Generate session ID
    sessionId = Date.now().toString();
    
    // Start EventSource for real-time updates
    const url = '/scan';
    
    try {
        const response = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                host: host,
                start_port: parseInt(startPort),
                end_port: parseInt(endPort),
                session_id: sessionId
            })
        });
        
        if (!response.ok) {
            throw new Error('Failed to start scan');
        }
        
        // Read the stream
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        
        while (true) {
            const { done, value } = await reader.read();
            
            if (done) {
                break;
            }
            
            // Decode the chunk
            const chunk = decoder.decode(value);
            const lines = chunk.split('\n');
            
            for (const line of lines) {
                if (line.startsWith('data: ')) {
                    const data = JSON.parse(line.substring(6));
                    handleScanResult(data);
                }
            }
        }
        
        // Scan completed
        completeScan();
        
    } catch (error) {
        console.error('Scan error:', error);
        displayError('Error: Connection to server failed.');
        resetUI();
    }
}

/**
 * Stop the current scan
 */
async function stopScan() {
    if (!isScanning || !sessionId) {
        return;
    }
    
    try {
        await fetch('/stop', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                session_id: sessionId
            })
        });
        
        progressInfo.textContent = 'Stopping scan...';
        
    } catch (error) {
        console.error('Error stopping scan:', error);
    }
}

/**
 * Validate user inputs
 */
async function validateInputs(host, startPort, endPort) {
    try {
        const response = await fetch('/validate', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                host: host,
                start_port: startPort,
                end_port: endPort
            })
        });
        
        return await response.json();
        
    } catch (error) {
        return {
            valid: false,
            error: 'Error: Failed to validate inputs.'
        };
    }
}

/**
 * Handle scan result from server
 */
function handleScanResult(result) {
    switch (result.type) {
        case 'info':
            displayResult(result.message, 'info');
            break;
            
        case 'separator':
            displayResult(result.message, 'separator');
            break;
            
        case 'open':
            stats.open++;
            displayResult(result.message, 'open');
            break;
            
        case 'closed':
            stats.closed++;
            displayResult(result.message, 'closed');
            break;
            
        case 'error':
            displayResult(result.message, 'error');
            resetUI();
            break;
            
        case 'progress':
            updateProgress(result.progress, result.current_port);
            break;
            
        case 'complete':
            displayResult(result.message, 'complete');
            if (result.summary) {
                displaySummary(result.summary);
            }
            break;
    }
}

/**
 * Display a result line in the results container
 */
function displayResult(message, type) {
    const line = document.createElement('div');
    line.className = `result-line result-${type}`;
    line.textContent = message;
    
    // Remove placeholder if it exists
    const placeholder = resultsContainer.querySelector('.placeholder');
    if (placeholder) {
        placeholder.remove();
    }
    
    resultsContainer.appendChild(line);
    
    // Auto-scroll to bottom
    resultsContainer.scrollTop = resultsContainer.scrollHeight;
}

/**
 * Display error message
 */
function displayError(message) {
    displayResult(message, 'error');
}

/**
 * Update progress bar
 */
function updateProgress(percentage, currentPort) {
    progressBar.style.width = percentage + '%';
    progressText.textContent = percentage + '%';
    progressInfo.textContent = `Scanning port ${currentPort}...`;
}

/**
 * Display scan summary and statistics
 */
function displaySummary(summary) {
    // Update statistics display
    document.getElementById('statTotal').textContent = summary.total;
    document.getElementById('statOpen').textContent = summary.open;
    document.getElementById('statClosed').textContent = summary.closed;
    
    // Show stats card
    statsCard.style.display = 'block';
    
    // Display summary in results
    displayResult(`Total ports scanned: ${summary.total}`, 'info');
    displayResult(`Open ports: ${summary.open}`, 'info');
    displayResult(`Closed ports: ${summary.closed}`, 'info');
}

/**
 * Clear results display
 */
function clearResults() {
    resultsContainer.innerHTML = '<p class="placeholder">Scan results will appear here...</p>';
    statsCard.style.display = 'none';
    progressCard.style.display = 'none';
}

/**
 * Complete scan and reset UI
 */
function completeScan() {
    resetUI();
    progressInfo.textContent = 'Scan completed successfully!';
}

/**
 * Reset UI to initial state
 */
function resetUI() {
    isScanning = false;
    sessionId = null;
    scanBtn.disabled = false;
    stopBtn.disabled = true;
    clearBtn.disabled = false;
}

/**
 * Initialize the application
 */
function init() {
    console.log('Network Port Scanner initialized');
    
    // Add enter key support for inputs
    document.getElementById('host').addEventListener('keypress', (e) => {
        if (e.key === 'Enter' && !isScanning) {
            startScan();
        }
    });
    
    document.getElementById('startPort').addEventListener('keypress', (e) => {
        if (e.key === 'Enter' && !isScanning) {
            startScan();
        }
    });
    
    document.getElementById('endPort').addEventListener('keypress', (e) => {
        if (e.key === 'Enter' && !isScanning) {
            startScan();
        }
    });
}

// Initialize when DOM is loaded
document.addEventListener('DOMContentLoaded', init);