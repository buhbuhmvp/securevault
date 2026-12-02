import React, { useState } from 'react';
import { View, Text, FlatList, TouchableOpacity, TextInput, StyleSheet } from 'react-native';
import { useVault } from '../context/VaultContext';

export default function VaultScreen({ navigation }) {
  const { items, loading } = useVault();
  const [search, setSearch] = useState('');

  const filtered = items.filter(i => {
    const data = i.data;
    const name = data.uri || data.cardholder || `${data.first || ''} ${data.last || ''}`.trim() || 'Note';
    return name.toLowerCase().includes(search.toLowerCase()) ||
           (data.username || '').toLowerCase().includes(search.toLowerCase());
  });

  const renderItem = ({ item }) => {
    const data = item.data;
    const icons = { 1: 'L', 2: 'N', 3: 'C', 4: 'I' };
    let title, subtitle;
    if (item.type === 1) { title = data.uri || '(no uri)'; subtitle = data.username || ''; }
    else if (item.type === 3) {
      title = `${data.brand} **** ${(data.number || '').slice(-4)}`;
      subtitle = data.cardholder || '';
    } else if (item.type === 4) {
      title = `${data.first || ''} ${data.last || ''}`.trim() || 'Identity';
      subtitle = data.email || '';
    } else { title = 'Secure Note'; subtitle = (data.notes || '').slice(0, 40); }

    return (
      <TouchableOpacity style={styles.item}
        onPress={() => navigation.navigate('Item', { item })}>
        <Text style={styles.icon}>[{icons[item.type] || '?'}]</Text>
        <View style={{ flex: 1 }}>
          <Text style={styles.title}>{title}</Text>
          <Text style={styles.subtitle}>{subtitle}</Text>
        </View>
      </TouchableOpacity>
    );
  };

  if (loading) return <View style={styles.center}><Text style={{ color: '#fff' }}>Loading...</Text></View>;

  return (
    <View style={styles.container}>
      <TextInput style={styles.search} placeholder="Search..."
        placeholderTextColor="#888" value={search} onChangeText={setSearch} />
      <FlatList data={filtered} keyExtractor={i => String(i.id)} renderItem={renderItem} />
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#1e1e1e', padding: 12 },
  center: { flex: 1, justifyContent: 'center', alignItems: 'center', backgroundColor: '#1e1e1e' },
  search: { backgroundColor: '#2a2a2a', color: '#fff', padding: 12, borderRadius: 6, marginBottom: 12 },
  item: { flexDirection: 'row', alignItems: 'center', backgroundColor: '#2a2a2a', padding: 12, borderRadius: 6, marginBottom: 8 },
  icon: { fontSize: 16, marginRight: 12, color: '#fff', fontFamily: 'monospace' },
  title: { color: '#fff', fontSize: 16, fontWeight: '600' },
  subtitle: { color: '#888', fontSize: 13, marginTop: 2 },
});
