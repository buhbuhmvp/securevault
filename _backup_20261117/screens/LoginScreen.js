import React, { useState } from 'react';
import { View, Text, TextInput, Button, StyleSheet } from 'react-native';
import * as SecureStore from 'expo-secure-store';

export default function LoginScreen({ onUnlock }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [server, setServer] = useState('http://10.0.2.2:5000');

  const handleLogin = async () => {
    await SecureStore.setItemAsync('username', username);
    await SecureStore.setItemAsync('serverUrl', server);
    onUnlock(password);
  };

  return (
    <View style={styles.container}>
      <Text style={styles.title}>SecureVault</Text>
      <TextInput style={styles.input} placeholder="Server URL"
        value={server} onChangeText={setServer} autoCapitalize="none" />
      <TextInput style={styles.input} placeholder="Username"
        value={username} onChangeText={setUsername} autoCapitalize="none" />
      <TextInput style={styles.input} placeholder="Master password"
        value={password} onChangeText={setPassword} secureTextEntry />
      <Button title="Unlock" onPress={handleLogin} />
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 24, justifyContent: 'center', backgroundColor: '#1e1e1e' },
  title: { fontSize: 28, color: '#fff', textAlign: 'center', marginBottom: 32 },
  input: { backgroundColor: '#2a2a2a', color: '#fff', padding: 12, borderRadius: 6, marginBottom: 12 },
});
