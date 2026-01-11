# NORA - Network Operations Remote Agent

## Overview

**NORA (Network Operations Remote Agent)** is an remote adminstration tool developed for educational purposes and authorize penetration testing. It implements a secure client-server architecture with end-to-end encryption using AES/RSA.

- Developer: Isaac Bumizi
- Version: 1.0.0
- Codename: Shadow Protocol
- Status: Educational Release

> ⚠ Legal Disclaimer
> - NORA is intended STRICTLY for: Educational purposes in cybersecurity, Authorizes penetration testing on systems you own, Security research in controlled environments
> - Unauthorized use of this tool on systems you do not own or have explicit permission to test is: Illegal in most jurisdictions, A violation of computer fraud laws, Ethically wrong
> - By using this software, you agree to use it responsibly and legally

## Features

### Security & Encryption

- **Hybrid Encryption**: RSA-2048 key exchange + AES-256-GCM session encryption
- **Perfect Forward Secrecy**: Unique session keys for each connection
- **Certificate Validation**: Mutual authentication betwen client and server

#### Network Capabilities

- **Auto-Discovery**: UDP broadcast for automatic network discovery
- **Multi-Client Support**: Manage multiple simultaneous connections
- **Reconnection Logic**: Automatic reconnection with exponential backorff
- **Websocket Protocol**: Efficient bidirectional communication

#### Remote Operations

- **Command Execution**: Remote shell command execution
- **File Management**: Upload/download files with integrity verification
- **Process Management**: Execute and manage remote processes
- **System Information**: Gather detailed system intelligence

### Surveillance Features

- **Screen Capture**: Take screenshots remotely
- **Webcam Access**: Capture images from webcam
- **Live Streaming**: Real-time video streaming with recording capability
- **Audio Surveillance**: Capture microphone audio with recording

### Advanced Capabilities

- **Cross-Platform**: Windows support with Linux compatibility planed
- **Modular Design**: Easy to extend with new features
- **Logging System**: Comprehensive activity logging


## Installation

### Prerequisites

- Python 3.8 or higher
- pip package manager
- Adminstrative privileges (for certain features)

### Step1: Clone Repository

Close this repository with: 
```bash
git clone https://github.com/isaacbumizi-dev/Nora
cd Nora
```

### Step2: Install Dependencies

Install dependencies with:
```bash
pip install -r requirements.txt
```

## Usage

### Starting the Server
1. Basic usage (default port 4275)
    ```bash
   python main.py
    ```
2. Specify IP and port
    ```bash
   python main.py -lh 0.0.0.0 -p 5555
    ```
3. Help menu
    ```bash
   python main.py --help
    ```

### Client Deployment

The client automatically discovers the server via UDP broadcast on port 44479

1. Run Client (auto-discovers server)
   ```bash
   python client.py
   ```
2. For production: compile to executable
   ```bash
   python -m PyInstaller --onefile --noconsole --name="Your favorite name" client.py
   ```

### Command Interface

Once connected, use these commands:

```
@Client-PC@ :> --help                        : show help message
@Client-PC@ :> ls/dir                        : List files in a directory
@Client-PC@ :> screenshot                    : Take screenshot (Windows only)
@Client-PC@ :> upload <file path>            : Send file to client
@Client-PC@ :> download <fichier>            : Download file from client
@Client-PC@ :> exec <programme>              : Execute program
@Client-PC@ :> sessions                      : View all connections
@Client-PC@ :> target <numèro>               : Change target
@Client-PC@ :> webcam -i <num camera>        : Take photo with webcam
@Client-PC@ :> livestream -i <num camera>    : Live video stream
@Client-PC@ :> listen                        : Listen to microphone
@Client-PC@ :> stop_listen                   : Stop listening to microphone
@Client-PC@ :> disks                         : View disk partitions (Windows only)
@Client-PC@ :> netstat                       : View network connections
@Client-PC@ :> kill                          : Stop session
@Client-PC@ :> exit                          : Quit and stop server
```

### Live Streaming Controls

During video streaming
- n: Night vision mode
- t: Thermal vision mode
- x: X-ray vision mode
- r: Normal vision mode
- q: Quit streaming

## Security Features

Encryption Protocol
```
1. Client generates RSA-2048 key pair
2. Server generates RSA-2048 key pair
3. Client sends public key to server
4. Server sends public key to client
5. Client generates random AES-256 key
6. Client encrypts AES key with server's public key
7. All further communication uses AES-256-GCM
8. New AES Key generated for each session
```

Security Measures
- Certificate Pinning: Prevents MIITM attacks
- Message Integritty: HMAC verification
- Replay Protection: Timestamp and nonce validation
- Key Rotation: Automatic key regeneration
- Secure Deletion: Cryptographic wipe of sensitive data

## Projetc Structure

```
Nora/
├── main.py                   # Server entry point
├── client.py                 # Client agent
├── requirements.txt          # Dependencies
├── README.md                 # This file
│
├── core/                     # Core modules
│   ├── server.py             # Main server logic
│   ├── discovery.py          # UDP discovery service
│   └── stream_handler.py     # Audio/video streaming
│
├── crypto/                   # Cryptography modules
│   ├── encryption.py         # Encryption/decryption
│   └── keys.py               # Key management
│
├── utils/                    # Utilities
│   ├── logger.py             # Logging system
│   └── helpers.py            # Helper functions
│
└── _WSData/                  # Data storage
    ├── Logs/                 # Log files
    ├── Download/             # Downloaded files
    ├── AudioRecord/          # Audio recordings
    └── VideoRecord/          # Video recordings
```

## Development

Building from Source

```bash
# Clone and setup
git clone https://github.com/isaacbumizi-dev/Nora
cd Nora
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt

# Build executable
python -m PyInstaller --onefile --noconsole --name="Your favorite name" client.py
python -m PyInstaller --onefile --name nora-server main.py
```

Testing Environement
```bash
# Start test server
python main.py -lh 0.0.0.0 -p 5555

# Run test client
python client.py
```

## Contributiing

We welcome contributions from the cybersecurity community for educational purposes.

**Contribution Guidelines**
1. Fork the repository
2. Create a feature branch
3. Commit changes with clear messages
4. Test thoroughly
5. Submit pull request

**Code Standars**
- Follow PEP 8 style guide
- Add docstrings to all functions
- Include type hints

**Reporting Issues**
- Security vulnerabilities (PRIVATELY)
- Bugs and errors
- Feature requests
- Documentation improvements

## Acknowledgments

- Developer: Isaac Bumizi
- Inspiration: Various open-source security tools
- Education: Security researchers and professionals

**Special Thanks**
To the cybersecurity community for fostering ethical hacking practives and continuous learning.
