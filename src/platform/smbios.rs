pub fn identifiers(firmware: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let length = u32::from_le_bytes(firmware.get(4..8)?.try_into().ok()?) as usize;
    let mut records = firmware.get(8..)?.get(..length)?;
    while records.len() >= 4 && records[0] != 127 {
        let size = records[1] as usize;
        if size < 4 {
            return None;
        }
        let strings = records.get(size..)?;
        let end = strings.windows(2).position(|pair| pair == [0, 0])?;
        if records[0] == 1 && size >= 24 {
            let mut uuid = <[u8; 16]>::try_from(&records[8..24]).ok()?;
            if (firmware[1], firmware[2]) >= (2, 6) {
                uuid[..4].reverse();
                uuid[4..6].reverse();
                uuid[6..8].reverse();
            }
            let platform_uuid = (uuid != [0; 16] && uuid != [255; 16]).then(|| {
                let mut text = String::with_capacity(36);
                for (index, byte) in uuid.iter().enumerate() {
                    if matches!(index, 4 | 6 | 8 | 10) {
                        text.push('-');
                    }
                    text.push_str(&format!("{byte:02X}"));
                }
                text
            });
            let serial = records[7]
                .checked_sub(1)
                .and_then(|index| strings[..end].split(|byte| *byte == 0).nth(index as usize))
                .and_then(|value| std::str::from_utf8(value).ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            return Some((platform_uuid, serial));
        }
        records = &strings[end + 2..];
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn decodes_little_endian_uuid_and_bounds_firmware_reads() {
        let mut firmware = vec![
            0, 3, 2, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 1, 24, 0, 0, 0, 0, 0, 2,
        ];
        firmware.extend(0..16);
        firmware.extend(b"maker\0serial\0\0");
        firmware[4] = (firmware.len() - 8) as u8;
        let (uuid, serial) = super::identifiers(&firmware).unwrap();
        assert_eq!(
            uuid.as_deref(),
            Some("03020100-0504-0706-0809-0A0B0C0D0E0F")
        );
        assert_eq!(serial.as_deref(), Some("serial"));
        for size in 0..firmware.len() {
            assert!(super::identifiers(&firmware[..size]).is_none());
        }
    }
}
