import React, { useState } from 'react';
import { View, Text, ScrollView, TouchableOpacity, StyleSheet, Alert } from 'react-native';
import * as Clipboard from 'expo-clipboard';

export default function ItemScreen({ route }) {
  const { item } = route.params;
  const data = item.data;
  const [showPw, setShowPw] = useState(false);

  const copy = async (text, label) => {
    await Clipboard.setStringAsync(text);
    Alert.alert('Copied', `${label} copied to clipboard`);
  };

  const Field = ({ label, value, secret, copyable }) => {
    if (!value) return null;
    return (
      <View style={styles.field}>
        <Text style={styles.label}>{label}</Text>
        <View style={styles.valueRow}>
          <Text style={styles.value}>{secret && !showPw ? '********' : value}</Text>
          <View style={styles.actions}>
            {secret && (
              <TouchableOpacity onPress={() => setShowPw(!showPw)}>
                <Text style={styles.actionBtn}>{showPw ? '[hide]' : '[show]'}</Text>
              </TouchableOpacity>
            )}
            {copyable && (
              <TouchableOpacity onPress={() => copy(value, label)}>
                <Text style={styles.actionBtn}>[copy]</Text>
              </TouchableOpacity>
            )}
          </View>
        </View>
      </View>
    );
  };

  return (
    <ScrollView style={styles.container}>
      {item.type === 1 && (
        <>
          <Field label="URI" value={data.uri} copyable />
          <Field label="Username" value={data.username} copyable />
          <Field label="Password" value={data.password} secret copyable />
          {data.totp && <Field label="TOTP" value={data.totp} />}
        </>
      )}
      {item.type === 2 && <Field label="Note" value={data.notes} />}
      {item.type === 3 && (
        <>
          <Field label="Cardholder" value={data.cardholder} />
          <Field label="Number" value={data.number} secret copyable />
          <Field label="Brand" value={data.brand} />
          <Field label="Expires" value={`${data.exp_month}/${data.exp_year}`} />
          <Field label="CVV" value={data.code} secret copyable />
        </>
      )}
      {item.type === 4 && (
        <>
          <Field label="Name" value={`${data.first || ''} ${data.last || ''}`.trim()} />
          <Field label="Email" value={data.email} copyable />
          <Field label="Phone" value={data.phone} copyable />
        </>
      )}
      {data.notes && item.type !== 2 && <Field label="Notes" value={data.notes} />}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#1e1e1e', padding: 16 },
  field: { marginBottom: 16 },
  label: { color: '#888', fontSize: 12, marginBottom: 4 },
  valueRow: { flexDirection: 'row', alignItems: 'center' },
  value: { color: '#fff', fontSize: 16, flex: 1 },
  actions: { flexDirection: 'row' },
  actionBtn: { fontSize: 14, marginLeft: 12, color: '#4a9eff' },
});
