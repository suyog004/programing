import os
import hashlib
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import time
import re
from collections import defaultdict

class AntivirusScanner:
    def __init__(self, root):
        self.root = root
        self.root.title("Simple Antivirus Scanner")
        self.root.geometry("800x600")
        self.root.resizable(True, True)
        
        # Initialize virus database (signatures)
        self.virus_signatures = self.load_virus_signatures()
        
        # Heuristic patterns
        self.suspicious_patterns = [
            rb'cmd.exe',
            rb'powershell.exe',
            rb'regsvr32.exe',
            rb'rundll32.exe',
            rb'schtasks.exe',
            rb'wmic.exe',
            rb'certutil.exe',
            rb'bitsadmin.exe',
            rb'mshta.exe',
            rb'cscript.exe',
            rb'wscript.exe',
            rb'CreateRemoteThread',
            rb'VirtualAlloc',
            rb'WriteProcessMemory',
            rb'CreateProcess',
            rb'SetWindowsHookEx',
            rb'GetAsyncKeyState',
            rb'URLDownloadToFile',
            rb'InternetOpen',
            rb'InternetConnect',
            rb'HttpSendRequest',
            rb'GetProcAddress',
            rb'LoadLibrary',
            rb'WriteFile',
            rb'ReadFile',
            rb'DeleteFile',
            rb'CreateFile',
            rb'OpenProcess',
            rb'TerminateProcess',
            rb'ExitProcess',
            rb'Sleep',
            rb'Inject',
            rb'Keylogger',
            rb'Stealer',
            rb'Trojan',
            rb'Backdoor',
            rb'Rootkit',
            rb'Spyware',
            rb'Adware',
            rb'Worm',
            rb'Virus',
            rb'Malware',
            rb'Ransom',
            rb'Encrypt',
            rb'Decrypt',
            rb'Password',
            rb'Login',
            rb'Credit',
            rb'Bank',
            rb'Paypal',
            rb'Bitcoin',
            rb'Wallet'
        ]
        
        # Suspicious file extensions
        self.suspicious_extensions = {
            '.exe', '.bat', '.cmd', '.com', '.pif', '.scr', '.vbs', '.js', 
            '.jar', '.app', '.deb', '.pkg', '.dmg', '.iso', '.zip', '.rar', 
            '.7z', '.tar', '.gz', '.dll', '.sys', '.drv', '.ocx', '.cpl'
        }
        
        # Create GUI
        self.create_gui()
        
    def load_virus_signatures(self):
        """Load known virus signatures (MD5 hashes)."""
        return {
        "44d88612fea8a8f36de82e1278abb02f": "EICAR-Test-File",
        "db349b97c37d22f5ea1d1841e3c89eb4": "WannaCry Ransomware",
        "71b6a493388e7d0b40c83ce903bc6b04": "NotPetya Ransomware",
        "bc3532085a0b4febd9eed51aac2180d0": "Emotet Trojan",
        "e2fc714c4727ee9395f324cd2e7f331f": "Zeus Banking Trojan",
        "5f4dcc3b5aa765d61d8327deb882cf99": "Mirai IoT Botnet Malware",
        "c4f1be05d41d5d8d1d3e78171dd1deb9": "Dridex Banking Trojan",
        "6d83f747e6b6c40e08b3be040a6f68b7": "Locky Ransomware",
        "9d2c3e9a7e0b919664b982d5e1a6d9a7": "AgentTesla Keylogger"
    }

    
    def create_gui(self):
        """Create the GUI interface"""
        # Main frame
        self.main_frame = ttk.Frame(self.root, padding="10")
        self.main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Title
        title_label = ttk.Label(self.main_frame, text="Simple Antivirus Scanner", 
                              font=("Helvetica", 16, "bold"))
        title_label.pack(pady=10)
        
        # Scan options frame
        options_frame = ttk.LabelFrame(self.main_frame, text="Scan Options", padding="10")
        options_frame.pack(fill=tk.X, pady=10)
        
        # File selection
        file_frame = ttk.Frame(options_frame)
        file_frame.pack(fill=tk.X, pady=5)
        
        self.file_path_var = tk.StringVar()
        file_entry = ttk.Entry(file_frame, textvariable=self.file_path_var, width=60)
        file_entry.pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        
        browse_button = ttk.Button(file_frame, text="Browse", command=self.browse_file)
        browse_button.pack(side=tk.RIGHT, padx=5)
        
        # Scan type selection
        scan_type_frame = ttk.Frame(options_frame)
        scan_type_frame.pack(fill=tk.X, pady=5)
        
        self.scan_type_var = tk.StringVar(value="quick")
        ttk.Radiobutton(scan_type_frame, text="Quick Scan (Signature-based only)", 
                       variable=self.scan_type_var, value="quick").pack(side=tk.LEFT, padx=10)
        ttk.Radiobutton(scan_type_frame, text="Full Scan (Signature + Heuristic)", 
                       variable=self.scan_type_var, value="full").pack(side=tk.LEFT, padx=10)
        
        # Scan button
        scan_button = ttk.Button(self.main_frame, text="Start Scan", command=self.start_scan)
        scan_button.pack(pady=10)
        
        # Progress bar
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(self.main_frame, variable=self.progress_var, 
                                          maximum=100, length=700, mode='determinate')
        self.progress_bar.pack(pady=5)
        
        # Status label
        self.status_var = tk.StringVar(value="Ready to scan")
        status_label = ttk.Label(self.main_frame, textvariable=self.status_var)
        status_label.pack(pady=5)
        
        # Results frame
        results_frame = ttk.LabelFrame(self.main_frame, text="Scan Results", padding="10")
        results_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        # Results text area
        self.results_text = scrolledtext.ScrolledText(results_frame, wrap=tk.WORD, width=80, height=15)
        self.results_text.pack(fill=tk.BOTH, expand=True)
        
        # Configure text tags for coloring
        self.results_text.tag_config("clean", foreground="green")
        self.results_text.tag_config("warning", foreground="orange")
        self.results_text.tag_config("threat", foreground="red")
        self.results_text.tag_config("info", foreground="blue")
    
    def browse_file(self):
        """Browse for a file or directory to scan"""
        path = filedialog.askdirectory(title="Select Directory to Scan")
        if path:
            self.file_path_var.set(path)
    
    def start_scan(self):
        """Start the scanning process in a separate thread"""
        scan_path = self.file_path_var.get()
        if not scan_path:
            messagebox.showwarning("No Path Selected", "Please select a file or directory to scan.")
            return
        
        # Clear previous results
        self.results_text.delete(1.0, tk.END)
        self.progress_var.set(0)
        self.status_var.set("Scanning in progress...")
        
        # Start scanning in a separate thread to keep GUI responsive
        scan_thread = threading.Thread(target=self.scan_files, args=(scan_path,))
        scan_thread.daemon = True
        scan_thread.start()
    
    def scan_files(self, scan_path):
        """Scan files for malware"""
        try:
            # Get all files in the directory and subdirectories
            all_files = []
            for root, _, files in os.walk(scan_path):
                for file in files:
                    file_path = os.path.join(root, file)
                    all_files.append(file_path)
            
            total_files = len(all_files)
            if total_files == 0:
                self.root.after(0, lambda: self.status_var.set("No files found to scan"))
                return
            
            # Scan each file
            threats_found = 0
            suspicious_files = 0
            files_scanned = 0
            
            for i, file_path in enumerate(all_files):
                try:
                    # Update progress
                    progress = (i / total_files) * 100
                    self.root.after(0, lambda p=progress: self.progress_var.set(p))
                    self.root.after(0, lambda f=file_path: self.status_var.set(f"Scanning: {os.path.basename(f)}"))
                    
                    # Check if file is readable
                    if not os.access(file_path, os.R_OK):
                        self.root.after(0, lambda f=file_path: self.log_result(f, "Warning: File not readable", "warning"))
                        continue
                    
                    # Perform signature-based scan
                    is_malware, malware_name = self.signature_scan(file_path);
                    if is_malware:
                        threats_found += 1
                        self.root.after(0, lambda f=file_path, m=malware_name: 
                                       self.log_result(f, f"THREAT DETECTED: {m}", "threat"))
                        continue
                    
                    # Perform heuristic scan if full scan is selected
                    if self.scan_type_var.get() == "full":
                        suspicious_score = self.heuristic_scan(file_path)
                        if suspicious_score > 0:
                            suspicious_files += 1
                            self.root.after(0, lambda f=file_path, s=suspicious_score: 
                                           self.log_result(f, f"Suspicious (Score: {s}/10)", "warning"))
                        else:
                            self.root.after(0, lambda f=file_path: self.log_result(f, "Clean", "clean"))
                    else:
                        self.root.after(0, lambda f=file_path: self.log_result(f, "Clean", "clean"))
                    
                    files_scanned += 1
                    
                    # Small delay to make progress visible
                    time.sleep(0.01)
                    
                except Exception as e:
                    self.root.after(0, lambda f=file_path, e=str(e): 
                                   self.log_result(f, f"Error scanning: {e}", "info"))
            
            # Update final status
            self.root.after(0, lambda: self.progress_var.set(100))
            self.root.after(0, lambda: self.status_var.set(
                f"Scan complete. Files scanned: {files_scanned}, Threats found: {threats_found}, Suspicious files: {suspicious_files}"))
            
            # Show summary if threats were found
            if threats_found > 0:
                self.root.after(0, lambda: messagebox.showwarning(
                    "Threats Detected", f"Found {threats_found} malware threats!"))
            elif suspicious_files > 0:
                self.root.after(0, lambda: messagebox.showinfo(
                    "Scan Complete", f"Scan complete. Found {suspicious_files} suspicious files."))
            else:
                self.root.after(0, lambda: messagebox.showinfo(
                    "Scan Complete", "No threats detected. Your system appears to be clean."))
        
        except Exception as e:
            self.root.after(0, lambda: self.status_var.set(f"Error during scan: {str(e)}"))
            self.root.after(0, lambda: messagebox.showerror("Scan Error", f"An error occurred during scanning: {str(e)}"))
    
    def signature_scan(self, file_path):
        """Perform signature-based scan on a file"""
        try:
            # Calculate file hash (MD5 for simplicity, in real AV use SHA256)
            hasher = hashlib.md5()
            with open(file_path, 'rb') as f:
                # Read file in chunks to handle large files
                chunk_size = 8192
                while chunk := f.read(chunk_size):
                    hasher.update(chunk)
            
            file_hash = hasher.hexdigest()
            
            # Check if hash matches any known malware signatures
            if file_hash in self.virus_signatures:
                return True, self.virus_signatures[file_hash]
            
            return False, None
        
        except Exception:
            return False, None
    
    def heuristic_scan(self, file_path):
        """Perform heuristic analysis on a file"""
        try:
            suspicious_score = 0
            
            # Check file extension
            _, ext = os.path.splitext(file_path)
            if ext.lower() in self.suspicious_extensions:
                suspicious_score += 2
            
            # Check file size (very small or very large files can be suspicious)
            file_size = os.path.getsize(file_path)
            if file_size < 1024:  # Less than 1KB
                suspicious_score += 1
            elif file_size > 100 * 1024 * 1024:  # Greater than 100MB
                suspicious_score += 1
            
            # Read file content for pattern matching
            with open(file_path, 'rb') as f:
                content = f.read(8192)  # Read first 8KB for pattern matching
            
            # Check for suspicious strings
            for pattern in self.suspicious_patterns:
                if pattern in content:
                    suspicious_score += 1
            
            # Check for high entropy (could indicate packing or encryption)
            entropy = self.calculate_entropy(content)
            if entropy > 7.5:  # High entropy threshold
                suspicious_score += 2
            
            # Check for many zeros (could indicate padding or obfuscation)
            if content.count(b'\x00') > len(content) * 0.3:  # More than 30% zeros
                suspicious_score += 1
            
            # Cap the score at 10
            return min(suspicious_score, 10)
        
        except Exception:
            return 0
    
    def calculate_entropy(self, data):
        """Calculate Shannon entropy of data"""
        if not data:
            return 0
        
        # Count frequency of each byte
        byte_counts = defaultdict(int)
        for byte in data:
            byte_counts[byte] += 1
        
        # Calculate entropy
        entropy = 0
        data_len = len(data)
        for count in byte_counts.values():
            probability = count / data_len
            entropy -= probability * (probability and math.log2(probability))
        
        return entropy
    
    def log_result(self, file_path, message, tag):
        """Log a scan result to the text widget"""
        self.results_text.insert(tk.END, f"{file_path}: {message}\n", tag)
        self.results_text.see(tk.END)  # Scroll to the end

# Import math for entropy calculation
import math

if __name__ == "__main__":
    root = tk.Tk()
    app = AntivirusScanner(root)
    root.mainloop()