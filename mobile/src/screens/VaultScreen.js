/**
 * Vault list screen — search, item type icons, copy actions.
 *
 * Data shape: items are flat objects ({ id, type, uri, username, password, ... })
 * because VaultContext spreads the decrypted payload. The previous version
 * expected item.data.username and therefore threw on every render.
 */

import React, { useMemo, useState } from 'react';
import {
  View, Text, FlatList, TouchableOpacity, TextInput, StyleSheet,
  Platform, ToastAndroid, Alert,
} from 'react-native';
import * as Clipboard from 'expo-clipboard';
import { useVault } from '../context/VaultContext';

const TYPE_LABEL = { 1: 'Login', 2: 'Note', 3: 'Card', 4: 'Identity' };
const TYPE_COLOR = { 1: '#5b8cff', 2: '#38d39f', 3: '#ffb340', 4: '#7c5cff' };

function titleOf(item) {
  if (item.type === 3) return `${item.brand || 'Card'} •••• ${String(item.number || '').slice(-4)}`;
  if (item.type === 4) return `${item.first || ''} ${item.last || ''}`.trim() || 'Identity';
  if (item.type === 2) return item.name || 'Secure note';
  return item.name || item.uri || 'Untitled';
}

function subtitleOf(item) {
  if (item.type === 3) return item.cardholder || '';
  if (item.type === 4) return item.email || '';
  if (item.type === 2) return (item.notes || '').slice(0, 46);
  return item.username || item.uri || '';
}

export default function VaultScreen({ navigation }) {
  const { items, touch } = useVault();
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return items;
    return items.filter((i) =>
      titleOf(i).toLowerCase().includes(q) ||
      (subtitleOf(i) || '').toLowerCase().includes(q));
  }, [items, search]);

  const notify = (msg) => {
    if (Platform.OS === 'android') ToastAndroid.show(msg, ToastAndroid.SHORT);
    else Alert.alert(msg);
  };

  const copy = async (value, label) => {
    if (!value) return notify(`No ${label} stored`);
    await Clipboard.setStringAsync(value);
    touch();
    notify(`${label} copied`);
    // Clear the clipboard shortly after so a secret does not linger.
    setTimeout(() => { Clipboard.setStringAsync('').catch(() => {}); }, 30000);
  };

  const renderItem = ({ item }) => (
    <TouchableOpacity
      style={styles.row}
      activeOpacity={0.75}
      onPress={() => navigation.navigate('Item', { item })}
    >
      <View style={[styles.badge, { backgroundColor: TYPE_COLOR[item.type] || '#5b8cff' }]}>
        <Text style={styles.badgeText}>{(TYPE_LABEL[item.type] || '?').charAt(0)}</Text>
      </View>
      <View style={styles.meta}>
        <Text style={styles.name} numberOfLines={1}>{titleOf(item)}</Text>
        <Text style={styles.sub} numberOfLines={1}>{subtitleOf(item)}</Text>
      </View>
      {item.password ? (
        <TouchableOpacity style={styles.copyBtn} onPress={() => copy(item.password, 'Password')}>
          <Text style={styles.copyText}>Copy</Text>
        </TouchableOpacity>
      ) : null}
    </TouchableOpacity>
  );

  return (
    <View style={styles.container}>
      <TextInput
        style={styles.search}
        placeholder="Search vault..."
        placeholderTextColor="#4d5566"
        value={search}
        onChangeText={setSearch}
        autoCapitalize="none"
        autoCorrect={false}
      />
      <FlatList
        data={filtered}
        keyExtractor={(i) => String(i.id)}
        renderItem={renderItem}
        contentContainerStyle={filtered.length ? styles.list : styles.listEmpty}
        ListEmptyComponent={
          <View style={styles.empty}>
            <Text style={styles.emptyTitle}>
              {items.length ? 'No matches' : 'Vault is empty'}
            </Text>
            <Text style={styles.emptyText}>
              {items.length
                ? 'Try a different search.'
                : 'Push your vault from the desktop app, then unlock again.'}
            </Text>
          </View>
        }
      />
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#0b0d12', padding: 14 },
  search: {
    backgroundColor: '#12151d', color: '#e8ecf5', paddingHorizontal: 14, paddingVertical: 11,
    borderRadius: 11, borderWidth: 1, borderColor: '#232838', marginBottom: 12, fontSize: 14,
  },
  list: { paddingBottom: 24 },
  listEmpty: { flexGrow: 1, justifyContent: 'center' },
  row: {
    flexDirection: 'row', alignItems: 'center', gap: 12,
    backgroundColor: '#12151d', borderRadius: 12, borderWidth: 1,
    borderColor: '#232838', padding: 12, marginBottom: 8,
  },
  badge: { width: 34, height: 34, borderRadius: 9, alignItems: 'center', justifyContent: 'center' },
  badgeText: { color: '#0b0d12', fontWeight: '800', fontSize: 14 },
  meta: { flex: 1, minWidth: 0 },
  name: { color: '#e8ecf5', fontWeight: '600', fontSize: 14 },
  sub: { color: '#8b94a8', fontSize: 12, marginTop: 2 },
  copyBtn: {
    paddingHorizontal: 11, paddingVertical: 6, borderRadius: 8,
    borderWidth: 1, borderColor: '#2b3450', backgroundColor: '#171b25',
  },
  copyText: { color: '#5b8cff', fontSize: 12, fontWeight: '600' },
  empty: { alignItems: 'center', padding: 30 },
  emptyTitle: { color: '#8b94a8', fontSize: 15, fontWeight: '600', marginBottom: 6 },
  emptyText: { color: '#5a6377', fontSize: 12, textAlign: 'center', lineHeight: 18 },
});
