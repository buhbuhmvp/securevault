import React, { useState, useEffect } from 'react';
import { NavigationContainer } from '@react-navigation/native';
import { createStackNavigator } from '@react-navigation/stack';
import * as SecureStore from 'expo-secure-store';
import * as LocalAuthentication from 'expo-local-authentication';
import LoginScreen from './src/screens/LoginScreen';
import VaultScreen from './src/screens/VaultScreen';
import ItemScreen from './src/screens/ItemScreen';
import { VaultProvider } from './src/context/VaultContext';

const Stack = createStackNavigator();

export default function App() {
  const [unlocked, setUnlocked] = useState(false);
  const [masterPassword, setMasterPassword] = useState(null);

  useEffect(() => {
    (async () => {
      const hasHardware = await LocalAuthentication.hasHardwareAsync();
      const isEnrolled = await LocalAuthentication.isEnrolledAsync();
      if (hasHardware && isEnrolled) {
        const result = await LocalAuthentication.authenticateAsync({
          promptMessage: 'Unlock SecureVault',
        });
        if (result.success) {
          const saved = await SecureStore.getItemAsync('masterPassword');
          if (saved) { setMasterPassword(saved); setUnlocked(true); }
        }
      }
    })();
  }, []);

  const handleUnlock = async (password) => {
    setMasterPassword(password);
    await SecureStore.setItemAsync('masterPassword', password);
    setUnlocked(true);
  };

  if (!unlocked) return <LoginScreen onUnlock={handleUnlock} />;

  return (
    <VaultProvider masterPassword={masterPassword}>
      <NavigationContainer>
        <Stack.Navigator>
          <Stack.Screen name="Vault" component={VaultScreen} />
          <Stack.Screen name="Item" component={ItemScreen} />
        </Stack.Navigator>
      </NavigationContainer>
    </VaultProvider>
  );
}
