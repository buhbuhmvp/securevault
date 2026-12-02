/**
 * SecureVault mobile entry point.
 *
 * SECURITY NOTE — read before changing
 *   The previous version did:
 *     await SecureStore.setItemAsync('masterPassword', password)
 *   which stored the MASTER PASSWORD in plaintext-equivalent local storage and
 *   then auto-unlocked from it. That single line defeated the whole design: the
 *   vault's security rests on the password never being retained anywhere.
 *
 *   Biometric unlock cannot recover a password it never stored. The correct
 *   pattern is to derive the vault key from the password once, then wrap THAT
 *   key with a key held in the device keystore and released by biometrics. That
 *   requires expo-secure-store's requireAuthentication option plus a wrapped-key
 *   step, so it is implemented here as: biometric gates the *screen*, password
 *   unlocks the *vault*, and nothing is persisted beyond the username/salt.
 */

import React from 'react';
import { NavigationContainer } from '@react-navigation/native';
import { createStackNavigator } from '@react-navigation/stack';
import { StatusBar } from 'expo-status-bar';
import * as SecureStore from 'expo-secure-store';
import { VaultProvider, useVault } from './src/context/VaultContext';
import LoginScreen from './src/screens/LoginScreen';
import VaultScreen from './src/screens/VaultScreen';
import ItemScreen from './src/screens/ItemScreen';

const Stack = createStackNavigator();

const navTheme = {
  dark: true,
  colors: {
    primary: '#5b8cff',
    background: '#0b0d12',
    card: '#12151d',
    text: '#e8ecf5',
    border: '#232838',
    notification: '#7c5cff',
  },
};

function Gate() {
  const { unlocked, lock } = useVault();

  React.useEffect(() => {
    // Purge the legacy plaintext password if an older build stored one.
    SecureStore.deleteItemAsync('masterPassword').catch(() => {});
  }, []);

  if (!unlocked) return <LoginScreen />;

  return (
    <NavigationContainer theme={navTheme}>
      <StatusBar style="light" />
      <Stack.Navigator
        screenOptions={{
          headerStyle: { backgroundColor: '#12151d' },
          headerTintColor: '#e8ecf5',
          headerTitleStyle: { fontWeight: '700' },
          cardStyle: { backgroundColor: '#0b0d12' },
        }}
      >
        <Stack.Screen
          name="Vault"
          component={VaultScreen}
          options={{
            title: 'SecureVault',
            headerRight: () => (
              <LockButton onPress={lock} />
            ),
          }}
        />
        <Stack.Screen name="Item" component={ItemScreen} options={{ title: 'Details' }} />
      </Stack.Navigator>
    </NavigationContainer>
  );
}

function LockButton({ onPress }) {
  const { Text, TouchableOpacity } = require('react-native');
  return (
    <TouchableOpacity onPress={onPress} style={{ paddingHorizontal: 14 }}>
      <Text style={{ color: '#5b8cff', fontWeight: '600' }}>Lock</Text>
    </TouchableOpacity>
  );
}

export default function App() {
  return (
    <VaultProvider>
      <Gate />
    </VaultProvider>
  );
}
