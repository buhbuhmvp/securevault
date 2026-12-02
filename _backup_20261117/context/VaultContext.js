import React, { createContext, useState, useEffect, useContext } from 'react';
import * as SecureStore from 'expo-secure-store';
import { deriveKey, decryptPayload, computePasswordHash } from '../crypto';

const VaultContext = createContext();

export const VaultProvider = ({ children, masterPassword }) => {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [serverUrl, setServerUrl] = useState('http://10.0.2.2:5000');
  const [username, setUsername] = useState('');

  useEffect(() => {
    (async () => {
      const savedUrl = await SecureStore.getItemAsync('serverUrl');
      const savedUser = await SecureStore.getItemAsync('username');
      if (savedUrl) setServerUrl(savedUrl);
      if (savedUser) setUsername(savedUser);
      await loadVault();
    })();
  }, []);

  const loadVault = async () => {
    try {
      const salt = await SecureStore.getItemAsync('salt');
      if (!salt) { setLoading(false); return; }
      const pwHash = await computePasswordHash(masterPassword, salt);
      const loginRes = await fetch(`${serverUrl}/api/login`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password_hash: pwHash }),
      });
      if (!loginRes.ok) throw new Error('Login failed');
      const { token } = await loginRes.json();
      const vaultRes = await fetch(`${serverUrl}/api/vault`,
        { headers: { Authorization: `Bearer ${token}` } });
      const vaultData = await vaultRes.json();
      if (!vaultData.vault) { setLoading(false); return; }
      const blob = Uint8Array.from(atob(vaultData.vault), c => c.charCodeAt(0));
      const nonce = blob.slice(0, 12); const ct = blob.slice(12);
      const { encKey, macKey } = await deriveKey(masterPassword, salt);
      const enc = new TextEncoder();
      const km = await crypto.subtle.importKey(
        'raw', enc.encode(masterPassword), 'PBKDF2', false, ['deriveKey']);
      const syncKey = await crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: enc.encode(salt), iterations: 600000, hash: 'SHA-256' },
        km, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, syncKey, ct);
      const vault = JSON.parse(new TextDecoder().decode(pt));
      const decrypted = [];
      for (const it of vault.items || []) {
        if (it.deleted) continue;
        try {
          const data = JSON.parse(await decryptPayload(encKey, macKey, it.data_cipher));
          decrypted.push({ id: it.id, type: it.type, data });
        } catch (e) {}
      }
      setItems(decrypted);
    } catch (e) { console.error('Load vault failed:', e); }
    finally { setLoading(false); }
  };

  return (
    <VaultContext.Provider value={{ items, loading, serverUrl, setServerUrl, username, setUsername, loadVault }}>
      {children}
    </VaultContext.Provider>
  );
};

export const useVault = () => useContext(VaultContext);
