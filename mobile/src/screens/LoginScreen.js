/**
 * Login / unlock screen.
 *
 * The master password is sent to VaultContext.unlock() and used to derive keys
 * in memory. It is never written to storage and the field is cleared on submit.
 */

import React, { useState, useEffect } from 'react';
import {
  View, Text, TextInput, TouchableOpacity, StyleSheet, ActivityIndicator,
  KeyboardAvoidingView, Platform, ScrollView, Keyboard,
} from 'react-native';
import { useVault } from '../context/VaultContext';

export default function LoginScreen() {
  const { unlock, loading, error, username: savedUser, serverUrl, saveServer } = useVault();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [server, setServer] = useState(serverUrl || '');
  const [showServer, setShowServer] = useState(false);
  const [localError, setLocalError] = useState(null);

  useEffect(() => {
    if (savedUser) setUsername(savedUser);
  }, [savedUser]);

  useEffect(() => {
    if (serverUrl) setServer(serverUrl);
  }, [serverUrl]);

  const submit = async () => {
    Keyboard.dismiss();
    setLocalError(null);
    if (!username.trim() || !password) {
      setLocalError('Enter a username and master password');
      return;
    }
    await saveServer(server);
    const res = await unlock(username, password);
    setPassword('');
    if (!res.ok) setLocalError(res.error);
  };

  const shown = localError || error;

  return (
    <KeyboardAvoidingView
      style={styles.flex}
      behavior={Platform.OS === 'ios' ? 'padding' : undefined}
    >
      <ScrollView contentContainerStyle={styles.container} keyboardShouldPersistTaps="handled">
        <View style={styles.mark}>
          <Text style={styles.markText}>S</Text>
        </View>
        <Text style={styles.title}>SecureVault</Text>
        <Text style={styles.subtitle}>End-to-end encrypted</Text>

        <Text style={styles.label}>Username</Text>
        <TextInput
          style={styles.input}
          placeholder="your username"
          placeholderTextColor="#4d5566"
          value={username}
          onChangeText={setUsername}
          autoCapitalize="none"
          autoCorrect={false}
          textContentType="username"
        />

        <Text style={styles.label}>Master password</Text>
        <TextInput
          style={styles.input}
          placeholder="never leaves this device"
          placeholderTextColor="#4d5566"
          value={password}
          onChangeText={setPassword}
          secureTextEntry
          autoCapitalize="none"
          autoCorrect={false}
          onSubmitEditing={submit}
          returnKeyType="go"
        />

        <TouchableOpacity
          style={[styles.button, loading && styles.buttonDisabled]}
          onPress={submit}
          disabled={loading}
          activeOpacity={0.85}
        >
          {loading
            ? <ActivityIndicator color="#fff" />
            : <Text style={styles.buttonText}>Unlock vault</Text>}
        </TouchableOpacity>

        {shown ? (
          <View style={styles.errorBox}>
            <Text style={styles.errorText}>{shown}</Text>
          </View>
        ) : null}

        <TouchableOpacity onPress={() => setShowServer((v) => !v)} style={styles.linkRow}>
          <Text style={styles.link}>Server settings</Text>
        </TouchableOpacity>

        {showServer ? (
          <View>
            <Text style={styles.label}>Sync server URL</Text>
            <TextInput
              style={styles.input}
              placeholder="http://10.0.2.2:5000"
              placeholderTextColor="#4d5566"
              value={server}
              onChangeText={setServer}
              autoCapitalize="none"
              autoCorrect={false}
            />
            <Text style={styles.hint}>
              Android emulator reaches the host at 10.0.2.2. On a real phone use your
              PC's LAN or Tailscale address.
            </Text>
          </View>
        ) : null}
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  flex: { flex: 1, backgroundColor: '#0b0d12' },
  container: { padding: 26, paddingTop: 72, flexGrow: 1 },
  mark: {
    width: 54, height: 54, borderRadius: 15, alignSelf: 'center',
    backgroundColor: '#5b8cff', alignItems: 'center', justifyContent: 'center',
    marginBottom: 18,
  },
  markText: { color: '#fff', fontSize: 26, fontWeight: '800' },
  title: { fontSize: 24, color: '#e8ecf5', textAlign: 'center', fontWeight: '700' },
  subtitle: {
    fontSize: 11, color: '#5a6377', textAlign: 'center', marginTop: 5,
    marginBottom: 32, letterSpacing: 1.1, textTransform: 'uppercase',
  },
  label: {
    fontSize: 10, color: '#5a6377', marginBottom: 6, marginLeft: 2,
    letterSpacing: 0.7, textTransform: 'uppercase', fontWeight: '600',
  },
  input: {
    backgroundColor: '#12151d', color: '#e8ecf5', paddingHorizontal: 14, paddingVertical: 13,
    borderRadius: 11, marginBottom: 16, borderWidth: 1, borderColor: '#232838', fontSize: 15,
  },
  button: {
    backgroundColor: '#5b8cff', paddingVertical: 15, borderRadius: 11,
    alignItems: 'center', marginTop: 4,
  },
  buttonDisabled: { opacity: 0.6 },
  buttonText: { color: '#fff', fontWeight: '700', fontSize: 15 },
  errorBox: {
    backgroundColor: 'rgba(255,92,114,0.1)', borderColor: 'rgba(255,92,114,0.25)',
    borderWidth: 1, borderRadius: 10, padding: 12, marginTop: 16,
  },
  errorText: { color: '#ff8c9c', fontSize: 13, lineHeight: 19 },
  linkRow: { marginTop: 22, alignItems: 'center' },
  link: { color: '#5b8cff', fontSize: 13, fontWeight: '600' },
  hint: { color: '#5a6377', fontSize: 11, lineHeight: 16, marginTop: -6, marginBottom: 12 },
});
