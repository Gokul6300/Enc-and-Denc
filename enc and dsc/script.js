// =================================---------
// Stateful Settings
// =================================---------
let currentMode = 'encrypt'; // 'encrypt' or 'decrypt'

// =================================---------
// Toast Alert Management Helper
// =================================---------
function showToast(message) {
    const container = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.textContent = message;
    
    container.appendChild(toast);
    
    // Auto-remove after 2.8 seconds
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(10px)';
        toast.style.transition = 'all 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, 2500);
}

// =================================---------
// Random Cryptographic Key Generator
// =================================---------
function generateRandomKey() {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*';
    let key = '';
    const array = new Uint32Array(20);
    window.crypto.getRandomValues(array);
    for (let i = 0; i < array.length; i++) {
        key += chars[array[i] % chars.length];
    }
    document.getElementById('secretKey').value = key;
    resetOutput();
    showToast('Random key generated');
}

// =================================---------
// Tabs & Layout Triggers
// =================================---------
function setMode(mode) {
    currentMode = mode;
    
    // Toggle active classes on buttons
    document.getElementById('btnEncryptMode').classList.toggle('active', mode === 'encrypt');
    document.getElementById('btnDecryptMode').classList.toggle('active', mode === 'decrypt');
    
    // Update labels and placeholder texts
    const inputLabel = document.getElementById('inputLabel');
    const textInput = document.getElementById('textInput');
    const processBtn = document.getElementById('processBtn');
    
    if (mode === 'encrypt') {
        inputLabel.textContent = 'Enter original text:';
        textInput.placeholder = 'Type or paste your original text dataset here...';
        processBtn.textContent = 'Encrypt Text';
    } else {
        inputLabel.textContent = 'Enter encrypted Base64 string:';
        textInput.placeholder = 'Paste your encrypted base64 payload here...';
        processBtn.textContent = 'Decrypt Text';
    }
    
    resetOutput();
}

function resetOutput() {
    const resultsPanel = document.getElementById('resultsPanel');
    resultsPanel.classList.add('hidden');
    document.getElementById('textResult').value = '';
}

// =================================---------
// Bitwise Repeating XOR Engine
// =================================---------
function xorEncrypt(plainText, key) {
    if (!key) return plainText;
    
    // Convert string inputs into UTF-8 Byte Arrays
    const textEncoder = new TextEncoder();
    const textBytes = textEncoder.encode(plainText);
    const keyBytes = textEncoder.encode(key);
    const keyLen = keyBytes.length;
    
    const cipherBytes = new Uint8Array(textBytes.length);
    for (let i = 0; i < textBytes.length; i++) {
        cipherBytes[i] = textBytes[i] ^ keyBytes[i % keyLen];
    }
    
    // Output standard Base64 representation
    const binaryString = String.fromCharCode.apply(null, cipherBytes);
    return window.btoa(binaryString);
}

function xorDecrypt(base64Ciphertext, key) {
    if (!key) return base64Ciphertext;
    
    let cipherBytes;
    try {
        const decodedString = window.atob(base64Ciphertext.trim());
        cipherBytes = new Uint8Array(decodedString.length);
        for (let i = 0; i < decodedString.length; i++) {
            cipherBytes[i] = decodedString.charCodeAt(i);
        }
    } catch (e) {
        throw new Error('Payload characters are not in valid encrypted representation.');
    }
    
    const keyBytes = new TextEncoder().encode(key);
    const keyLen = keyBytes.length;
    
    const plainBytes = new Uint8Array(cipherBytes.length);
    for (let i = 0; i < cipherBytes.length; i++) {
        plainBytes[i] = cipherBytes[i] ^ keyBytes[i % keyLen];
    }
    
    return new TextDecoder().decode(plainBytes);
}

// =================================---------
// High-grade AES-256-GCM WebCrypto Engine
// =================================---------
async function getSymmetricKey(password, salt) {
    const enc = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
        "raw",
        enc.encode(password),
        { name: "PBKDF2" },
        false,
        ["deriveBits", "deriveKey"]
    );
    
    return window.crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 15000,
            hash: "SHA-256"
        },
        keyMaterial,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}

async function aesEncrypt(plainText, password) {
    const enc = new TextEncoder();
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    
    const cryptoKey = await getSymmetricKey(password, salt);
    
    const ciphertextBuffer = await window.crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv },
        cryptoKey,
        enc.encode(plainText)
    );
    
    // Assemble combined metrics: [Salt(16)] [IV(12)] [Ciphertext]
    const combinedBytes = new Uint8Array(16 + 12 + ciphertextBuffer.byteLength);
    combinedBytes.set(salt, 0);
    combinedBytes.set(iv, 16);
    combinedBytes.set(new Uint8Array(ciphertextBuffer), 28);
    
    const binaryString = String.fromCharCode.apply(null, combinedBytes);
    return window.btoa(binaryString);
}

async function aesDecrypt(base64Ciphertext, password) {
    let combinedBytes;
    try {
        const decodedString = window.atob(base64Ciphertext.trim());
        combinedBytes = new Uint8Array(decodedString.length);
        for (let i = 0; i < decodedString.length; i++) {
            combinedBytes[i] = decodedString.charCodeAt(i);
        }
    } catch (e) {
        throw new Error('Payload characters are not in valid encrypted representation.');
    }
    
    if (combinedBytes.length < 28) {
        throw new Error('Verification failed. Invalid key or corrupted payload.');
    }
    
    const salt = combinedBytes.slice(0, 16);
    const iv = combinedBytes.slice(16, 28);
    const ciphertext = combinedBytes.slice(28);
    
    const cryptoKey = await getSymmetricKey(password, salt);
    
    try {
        const decryptedBuffer = await window.crypto.subtle.decrypt(
            { name: "AES-GCM", iv: iv },
            cryptoKey,
            ciphertext
        );
        return new TextDecoder().decode(decryptedBuffer);
    } catch (e) {
        throw new Error('Verification failed. Invalid key or corrupted payload.');
    }
}

// =================================---------
// Principal Processing Coordinator
// =================================---------
async function processText() {
    const textInput = document.getElementById('textInput').value;
    const secretKey = document.getElementById('secretKey').value;
    const algo = document.getElementById('algoSelect').value;
    const processBtn = document.getElementById('processBtn');
    
    if (!textInput.trim()) {
        showToast('Please enter some text');
        return;
    }
    
    if (!secretKey) {
        showToast('Please enter a secret key');
        return;
    }
    
    processBtn.disabled = true;
    processBtn.textContent = 'Processing...';
    
    try {
        let result = '';
        if (currentMode === 'encrypt') {
            if (algo === 'aes') {
                result = await aesEncrypt(textInput, secretKey);
            } else {
                result = xorEncrypt(textInput, secretKey);
            }
            showToast('Encrypt complete');
        } else {
            if (algo === 'aes') {
                result = await aesDecrypt(textInput, secretKey);
            } else {
                result = xorDecrypt(textInput, secretKey);
            }
            showToast('Decrypt complete');
        }
        
        // Show result panel
        document.getElementById('textResult').value = result;
        document.getElementById('resultsPanel').classList.remove('hidden');
    } catch (err) {
        showToast(`Error: ${err.message}`);
        document.getElementById('textResult').value = `[ERROR] Processing interrupted: ${err.message}`;
        document.getElementById('resultsPanel').classList.remove('hidden');
    } finally {
        processBtn.disabled = false;
        processBtn.textContent = currentMode === 'encrypt' ? 'Encrypt Text' : 'Decrypt Text';
    }
}

// =================================---------
// Copy & Download Actions
// =================================---------
function copyResult() {
    const textResult = document.getElementById('textResult');
    if (!textResult.value || textResult.value.startsWith('[ERROR]')) return;
    
    textResult.select();
    navigator.clipboard.writeText(textResult.value).then(() => {
        showToast('Copied to clipboard');
    });
}

function downloadResult() {
    const textResult = document.getElementById('textResult').value;
    if (!textResult || textResult.startsWith('[ERROR]')) return;
    
    const blob = new Blob([textResult], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = currentMode === 'encrypt' ? 'encrypted_output.txt' : 'decrypted_output.txt';
    link.click();
    URL.revokeObjectURL(url);
    showToast('Download complete');
}

function clearFields() {
    document.getElementById('textInput').value = '';
    resetOutput();
    showToast('Cleared input fields');
}
