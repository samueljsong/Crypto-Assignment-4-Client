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

    const onEncryptAndSendAesKeyClickHandler = () => {
        
    }

    const onDecryptCiphertextClickHandler = () => {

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
            
        socket.on('receiveRsaPublicKey', onReceiveRsaPublicKey);
        socket.on('connect', onConnect);
        socket.on('disconnect', onDisconnect);

        return () => {
            socket.off('connect', onConnect);
            socket.off('disconnect', onDisconnect);
            socket.off('receiveRsaPublicKey', onReceiveRsaPublicKey);
        };
    }, []);

    const handleFile = (event) => {
        const file = event.target.files[0];
        console.log(file);

        const blob = new Blob([file], { type: file.type });
        
        console.log(blob);  
    }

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
            <input type="file" accept='image/*' onChange={handleFile} />
        </div>    
    </>
  )
}

export default App
