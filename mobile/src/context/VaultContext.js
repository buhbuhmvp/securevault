/**
 * SecureVault mobile vault state.
 *
 * Fixes over the previous version
 *   * the master password was never retained, so a biometric unlock left
 *     loadVault() running with `null` and nothing could be decrypted
 *   * the salt was read from SecureStore but nothing ever wrote it; it now
 *     comes from the server on login and is cached
 *   * the transport key UTF-8-encoded the base64 salt instead of decoding it
 *   * item keys used a different derivation from vault.py
 *
 * The master password is held in memory only and never persisted. Keys are
 * wiped on lock and on idle timeout.
 */

import React, { createContext, useState, useEffect, useContext, useRef, useCallback } from 'react';
import * as SecureStore from 'expo-secure-store';
import {
  deriveKey, decryptPayload, decryptVaultBlob, computePasswordHash,
} from '../crypto';

const VaultContext = createContext(null);

const DEFAULT_SERVER = 'http://10.0.2.2:5000'; // Android emulator -> host
const IDLE_LOCK_MS = 5 * 60 * 1000;

export const VaultProvider = ({ children }) => {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(false);
  const [unlocked, setUnlocked] = useState(false);
  const [error, setError] = useState(null);
  const [serverUrl, setServerUrl] = useState(DEFAULT_SERVER);
  const [username, setUsername] = useState('');

  const keys = useRef({ encKey: null, macKey: null });
  const lastUsed = useRef(0);

  useEffect(() => {
    (async () => {
      const savedUrl = await SecureStore.getItemAsync('serverUrl').catch(() => null);
      const savedUser = await SecureStore.getItemAsync('username').catch(() => null);
      if (savedUrl) setServerUrl(savedUrl);
      if (savedUser) setUsername(savedUser);
    })();
  }, []);

  const lock = useCallback(() => {
    keys.current = { encKey: null, macKey: null };
    setItems([]);
    setUnlocked(false);
  }, []);

  useEffect(() => {
    const t = setInterval(() => {
      if (unlocked && Date.now() - lastUsed.current > IDLE_LOCK_MS) lock();
    }, 30000);
    return () => clearInterval(t);
  }, [unlocked, lock]);

  const touch = () => { lastUsed.current = Date.now(); };

  async function api(path, opts = {}, token) {
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(`${serverUrl}${path}`, { ...opts, headers });
    let body = null;
    try { body = await res.json(); } catch (e) { /* empty body */ }
    if (!res.ok) {
      const err = new Error((body && body.error) || `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return body;
  }

  const unlock = async (user, masterPassword) => {
    setLoading(true);
    setError(null);
    try {
      const uname = String(user || '').trim().toLowerCase();
      if (!uname || !masterPassword) throw new Error('Username and master password required');

      const pwHash = await computePasswordHash(masterPassword, uname);

      let auth;
      try {
        auth = await api('/api/login', {
          method: 'POST', body: JSON.stringify({ username: uname, password_hash: pwHash }),
        });
      } catch (e) {
        if (e.status === 401 || e.status === 404) {
          auth = await api('/api/register', {
            method: 'POST', body: JSON.stringify({ username: uname, password_hash: pwHash }),
          });
        } else {
          throw e;
        }
      }

      if (!auth.salt) throw new Error('Server returned no salt - update the sync server');
      const saltHex = auth.salt;
      const iterations = auth.iterations || 600000;

      const { encKey, macKey } = await deriveKey(masterPassword, saltHex, iterations);
      keys.current = { encKey, macKey };

      const v = await api('/api/vault', {}, auth.token);
      const list = [];
      if (v.vault) {
        const vault = await decryptVaultBlob(masterPassword, saltHex, v.vault, iterations);
        for (const it of vault.items || []) {
          if (it.deleted || !it.data_cipher) continue;
          try {
            const data = JSON.parse(await decryptPayload(encKey, macKey, it.data_cipher));
            list.push({ id: it.id, type: it.type, ...data });
          } catch (e) {
            // one corrupt item must not hide the rest of the vault
          }
        }
      }

      await SecureStore.setItemAsync('username', uname);
      await SecureStore.setItemAsync('serverUrl', serverUrl);
      await SecureStore.setItemAsync('salt', saltHex);

      setUsername(uname);
      setItems(list);
      setUnlocked(true);
      touch();
      return { ok: true, count: list.length };
    } catch (e) {
      lock();
      setError(e.message);
      return { ok: false, error: e.message };
    } finally {
      setLoading(false);
    }
  };

  const saveServer = async (url) => {
    const clean = String(url || DEFAULT_SERVER).replace(/\/+$/, '');
    setServerUrl(clean);
    await SecureStore.setItemAsync('serverUrl', clean);
  };

  const refresh = async () => false; // requires the password by design

  return (
    <VaultContext.Provider value={{
      items, loading, unlocked, error, serverUrl, username,
      unlock, lock, saveServer, refresh, touch,
    }}>
      {children}
    </VaultContext.Provider>
  );
};

export const useVault = () => {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error('useVault must be used inside VaultProvider');
  return ctx;
};
