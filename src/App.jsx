import { useEffect } from 'react';
import './App.css'
import './styles/Component.css'
import { socket } from './socket';
import { useState } from 'react';

function App() {
    const [ aesKey             , setAesKey             ] = useState('');
    const [ encryptedAesKey    , setEncryptedAesKey    ] = useState('');
    const [ rsaPublicKey       , setRsaPublicKey       ] = useState('');
    const [ recipientPublicKey , setRecipientPublicKey ] = useState('');
    const [ rsaPrivateKey      , setRsaPrivateKey      ] = useState('');
    const [ isConnected        , setIsConnected        ] = useState(socket.connected);
    const apiUrl = 'http://localhost:5178/api/'

    const [imageFile, setImageFile] = useState(null);
    const [imageBlob, setImageBlob] = useState(null);
    const [previewUrl, setPreviewUrl] = useState("");

    const [encryptedImage, setEncryptedImage] = useState("");
    const [imageIv, setImageIv] = useState("");
    const [imageMimeType, setImageMimeType] = useState("");

    const onImageUploadChangeHandler = (e) => {
        const file = e.target.files?.[0];
        if (!file) return;

        // file is already a Blob
        setImageFile(file);
        setImageBlob(file);

        const url = URL.createObjectURL(file);
        setPreviewUrl(url);

        console.log("Uploaded file:", file);
        console.log("Is Blob:", file instanceof Blob);
    };

    const generateRsaKeyPair = async () => {
        fetch(apiUrl + 'rsa/generateRsaKeys', {
            method: 'GET',
            headers: {
                'Content-Type': 'application/json'
            }
        }).then(res => res.json()).then(data => {
            console.log(data);
            setRsaPublicKey(data.publicKey);
            setRsaPrivateKey(data.privateKey);
            socket.emit('sendRsaPublicKey', {
                rsaPublicKey: data.publicKey
            });
        });
    }

    const generateAesKey = async () => {
        fetch(apiUrl + 'aes/generateAesKey', {
            method: 'GET',
            headers: {
                'Content-Type': 'application/json'
            }
        }).then(res => res.json()).then(data => {
            console.log(data);
            setAesKey(data);
        });
    }

    const onGenerateAesKeyClickHandler = () => {
        generateAesKey();
    }

    const modPow = (base, exponent, modulus) =>{
        let result = 1n;
        base = base % modulus;
        while (exponent > 0n) {
            if (exponent % 2n === 1n) {
                result = (result * base) % modulus;
            }
            exponent = exponent >> 1n; // equivalent to exponent //= 2
            base = (base * base) % modulus;
        }
        return result;
    }

    const encryptAesKey = (base64Key, N_str, e_str) => {
        // 1. Base64 → bytes
        const binary = atob(base64Key);
        const bytes = Uint8Array.from(binary, char => char.charCodeAt(0));

        // 2. bytes → BigInt (m)
        let m = 0n;
        for (let byte of bytes) {
            m = (m << 8n) + BigInt(byte);
        }

        const N = BigInt(N_str);
        const e = BigInt(e_str);

        // 3. sanity check
        if (m >= N) {
            throw new Error("Message too large for RSA modulus");
        }

        // 4. RSA encryption: c = m^e mod N
        const c = modPow(m, e, N);

        return c.toString(); // send as string
    }

    const sendAesKeyToRecipient = async(encryptedKey) => {
        socket.emit('sendEncryptedAesKey', {
            encryptedAesKey: encryptedKey
        });
    };

    const onEncryptAndSendAesKeyClickHandler = () => {
        if (!aesKey) {
            console.log("AES key does not exist");
            return;
        }

        const encrypted = encryptAesKey(aesKey, recipientPublicKey.n, recipientPublicKey.e);

        console.log("Encrypted AES Key:", encrypted);

        sendAesKeyToRecipient(encrypted);
    }

    function bigIntToBytes(value, length) {
        const bytes = new Uint8Array(length);

        for (let i = length - 1; i >= 0; i--) {
            bytes[i] = Number(value & 255n);
            value >>= 8n;
        }

        return bytes;
    }

    const onDecryptCiphertextClickHandler = () => {
        const c = BigInt(encryptedAesKey);
        const N = BigInt(rsaPublicKey.n);
        const d = BigInt(rsaPrivateKey.d);

        console.log("Ciphertext to decrypt:", c.toString());
        console.log("RSA modulus N:", N.toString());
        console.log("RSA private exponent d:", d.toString());

        // RSA decryption: m = c^d mod N
        const m = modPow(c, d, N);

        // Convert BigInt back to bytes
        const bytes = bigIntToBytes(m, 32);

        // Convert bytes to Base64
        let binary = "";
        for (let byte of bytes) {
            binary += String.fromCharCode(byte);
        }

        console.log(btoa(binary)); // Base64 AES key again
        setAesKey(btoa(binary));
    }

    const bytesToBase64 = (bytes) => {
        let binary = "";
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    };

    const base64ToBytes = (base64) => {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);

        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }

        return bytes;
    };

    const onEncryptAndSendImageHandler = async () => {
        if (!imageBlob || !aesKey) {
            console.log("Missing image or AES key");
            return;
        }

        const keyBytes = base64ToBytes(aesKey);

        const cryptoKey = await crypto.subtle.importKey(
            "raw",
            keyBytes,
            { name: "AES-GCM" },
            false,
            ["encrypt"]
        );

        const iv = crypto.getRandomValues(new Uint8Array(12));
        const imageBuffer = await imageBlob.arrayBuffer();

        const encryptedBuffer = await crypto.subtle.encrypt(
            { name: "AES-GCM", iv },
            cryptoKey,
            imageBuffer
        );

        const encryptedBytes = new Uint8Array(encryptedBuffer);

        const payload = {
            encryptedImage: bytesToBase64(encryptedBytes),
            iv: bytesToBase64(iv),
            mimeType: imageBlob.type
        };
        console.log("Encrypted image payload:", payload);
        socket.emit("sendEncryptedImage", payload);
    }

    useEffect(() => {
        const onConnect = () => {
            setIsConnected(true);
            generateRsaKeyPair();
        };

        const onDisconnect = () => {
            setIsConnected(false);
        };

        const onReceiveRsaPublicKey = (data) => {
            console.log("received RSA public key object:", data);
            setRecipientPublicKey(data.rsaPublicKey);
        };

        const onReceiveEncryptedAesKey = (data) => {
            console.log("Received encrypted AES key:", data.encryptedAesKey);
            setEncryptedAesKey(data.encryptedAesKey);
        }
            
        socket.on('receiveRsaPublicKey', onReceiveRsaPublicKey);
        socket.on('receiveEncryptedAesKey', onReceiveEncryptedAesKey);
        socket.on('connect', onConnect);
        socket.on('disconnect', onDisconnect);
        socket.on("receiveEncryptedImage", (data) => {
            setEncryptedImage(data.encryptedImage);
            setImageIv(data.iv);
            setImageMimeType(data.mimeType);
        });

        return () => {
            socket.off('connect', onConnect);
            socket.off('disconnect', onDisconnect);
            socket.off('receiveRsaPublicKey', onReceiveRsaPublicKey);
            socket.off('receiveEncryptedAesKey', onReceiveEncryptedAesKey);
            socket.off("receiveEncryptedImage");
        };
    }, []);

    const handleFile = (event) => {
        const file = event.target.files[0];
        console.log(file);

        const blob = new Blob([file], { type: file.type });
        
        console.log(blob);  
    }

    const [decryptedPreviewUrl, setDecryptedPreviewUrl] = useState("");

    const onDecryptImageClickHandler = async () => {
        try {
            if (!encryptedImage || !imageIv || !imageMimeType) {
                console.log("Missing encrypted image data");
                return;
            }

            if (!aesKey) {
                console.log("AES key missing");
                return;
            }

            const keyBytes = base64ToBytes(aesKey);

            if (keyBytes.length !== 16 && keyBytes.length !== 32) {
                console.log("Invalid AES key length:", keyBytes.length);
                return;
            }

            const cryptoKey = await crypto.subtle.importKey(
                "raw",
                keyBytes,
                { name: "AES-GCM" },
                false,
                ["decrypt"]
            );

            const encryptedBytes = base64ToBytes(encryptedImage);
            const ivBytes = base64ToBytes(imageIv);

            const decryptedBuffer = await crypto.subtle.decrypt(
                { name: "AES-GCM", iv: ivBytes },
                cryptoKey,
                encryptedBytes
            );

            const decryptedBlob = new Blob([decryptedBuffer], {
                type: imageMimeType
            });

            const url = URL.createObjectURL(decryptedBlob);
            setDecryptedPreviewUrl(url);

            console.log("Image decrypted successfully");
        } catch (error) {
            console.error("Image decryption failed:", error);
        }
    };

  return (
    <>
        <div className='container'>
            <div className='button' onClick={onGenerateAesKeyClickHandler}>
                Generate Aes Key
            </div>
            <div className='button' onClick={onEncryptAndSendAesKeyClickHandler}>
                Encrypt and send Aes Key
            </div>
            <div className='button' onClick={onDecryptCiphertextClickHandler}>
                Decrypt Ciphertext
            </div>
            <input type="file" accept='image/*' onChange={onImageUploadChangeHandler} />
            {previewUrl && (
                <img
                    src={previewUrl}
                    alt="preview"
                    style={{ width: "250px", marginTop: "20px" }}
                />
            )}
            <div className='button' onClick={onEncryptAndSendImageHandler}>Encrypt And Send Image</div>
            <div className='button' onClick={onDecryptImageClickHandler}>Decrypt Received Image</div>
            {decryptedPreviewUrl && (
                <img
                    src={decryptedPreviewUrl}
                    alt="decrypted preview"
                    style={{ width: "250px", marginTop: "20px" }}
                />
            )}
        </div>    
    </>
  )
}

export default App
