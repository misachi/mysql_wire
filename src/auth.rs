use std::collections::BTreeMap;
use std::io::{self, Cursor, Read, Write};
use std::net::TcpStream;

use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};

// Capability Flag for plugin authentication
const CLIENT_PLUGIN_AUTH: u32 = 0x00080000; // 1 << 19

// Capability Flags for Handshake Response
const CLIENT_PROTOCOL_41: u32 = 0x00000200;
// const CLIENT_SECURE_CONNECTION: u32 = 0x00008000;
const CLIENT_CONNECT_WITH_DB: u32 = 0x00000008;

const AUTH_OK: u32 = 0x00;
const AUTH_OK_EOF: u32 = 0xFE;
const AUTH_MORE_DATA: u32 = 0x01;
const AUTH_SWITCH_REQUEST: u32 = 0xFE;
const AUTH_ERR: u32 = 0xFF;

const DEFAULT_AUTH_METHOD: &str = "caching_sha2_password";

#[allow(dead_code)]
#[derive(Debug)]
struct HandshakeV10 {
    protocol_version: u8,
    server_version: String,
    thread_id: u32,
    auth_plugin_data_part_1: [u8; 8],
    capability_flags: u32,
    character_set: u8,
    status_flags: u16,
    auth_plugin_data_len: Option<u8>,
    auth_plugin_data_part_2: Vec<u8>,
    auth_plugin_name: Option<String>,
}

fn encrypt_password_with_pem(
    pem_str: &str,
    password: &str,
    nonce: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // Parse the RSA Public Key from the PEM string string sent by MySQL
    let public_key = RsaPublicKey::from_public_key_pem(pem_str)?;

    // Prepare the password bytes.
    // If the password string is empty, MySQL expects a single 0x00 null-byte terminator.
    let mut password_bytes = if password.is_empty() {
        vec![0u8]
    } else {
        let mut bytes = password.as_bytes().to_vec();
        bytes.push(0); // Null-terminated string
        bytes
    };

    // Obfuscate the password: XOR every byte with the handshake scramble/nonce
    for i in 0..password_bytes.len() {
        password_bytes[i] ^= nonce[i % nonce.len()];
    }

    // Encrypt using RSA-OAEP with a SHA-1 hash framework (as specified by MySQL 8.0.5+)
    let mut rng = rand::thread_rng(); // Requires the `rand` crate
    let padding = Oaep::new::<Sha1>();
    let encrypted_bytes = public_key.encrypt(&mut rng, padding, &password_bytes)?;

    Ok(encrypted_bytes)
}

fn scramble_caching_sha2(password: &str, nonce: &[u8]) -> [u8; 32] {
    let password_bytes = password.as_bytes();

    // Hash1 = SHA256(password)
    let hash1 = Sha256::digest(password_bytes);

    // Hash2 = SHA256(Hash1)
    let hash2 = Sha256::digest(&hash1);

    // Hash3 = SHA256(Hash2 + nonce)
    let mut hasher = Sha256::new();
    hasher.update(&hash2);
    hasher.update(nonce);
    let hash3 = hasher.finalize();

    // Outbound = Hash1 XOR Hash3
    let mut scramble = [0u8; 32];
    for i in 0..32 {
        scramble[i] = hash1[i] ^ hash3[i];
    }

    scramble
}

/// https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_handshake_response.html
fn send_handshake_response(
    stream: &mut TcpStream,
    username: &str,
    auth_data: &[u8],
    plugin_name: &str,
    database_name: Option<&str>,
    seq_id: u8,
) -> io::Result<()> {
    // Allocate a buffer wrapped inside a Cursor
    let mut cursor = Cursor::new(Vec::new());

    // client_flag (int<4>) - Enable Protocol 41 and Plugin Auth
    let mut client_flags = CLIENT_PROTOCOL_41 | CLIENT_PLUGIN_AUTH;
    if let Some(_) = database_name {
        client_flags |= CLIENT_CONNECT_WITH_DB;
    }
    cursor.write_all(&client_flags.to_le_bytes())?;

    // max_packet_size (int<4>) - e.g., 16MB (0x01000000)
    let max_packet_size: u32 = 0x01000000;
    cursor.write_all(&max_packet_size.to_le_bytes())?;

    // character_set (int<1>) - e.g., 33 for utf8_general_ci
    cursor.write_all(&[33])?;

    // filler (string[23]) - All 0s
    cursor.write_all(&[0u8; 23])?;

    // username (string<NUL>)
    cursor.write_all(username.as_bytes())?;
    cursor.write_all(&[0x00])?; // NULL terminator

    // auth_response (Handling the "else" branch: auth_response_length + data)
    // Note: Assuming CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA is NOT set for simplicity.
    cursor.write_all(&[auth_data.len() as u8])?;
    cursor.write_all(auth_data)?;

    // database_name (string<NUL>) - Conditional on CLIENT_CONNECT_WITH_DB
    if (client_flags & CLIENT_CONNECT_WITH_DB) != 0 {
        if let Some(db_name) = database_name {
            cursor.write_all(db_name.as_bytes())?;
            cursor.write_all(&[0x00])?; // NULL terminator
        }
    }

    // client_plugin_name (string<NUL>) - Conditional on CLIENT_PLUGIN_AUTH
    if (client_flags & CLIENT_PLUGIN_AUTH) != 0 {
        cursor.write_all(plugin_name.as_bytes())?;
        cursor.write_all(&[0x00])?; // NULL terminator
    }

    // Extract the completed payload vector out of the cursor
    let payload = cursor.into_inner();
    let packet_len = payload.len();

    let mut header = [0u8; 4];

    // 3 bytes for payload length (Little-Endian)
    write_packet_header(&mut header, packet_len, seq_id);

    // Write network frame to the raw TCP stream
    stream.write_all(&header)?;
    stream.write_all(&payload)?;
    stream.flush()?;

    Ok(())
}

fn parse_handshake_v10(payload: &[u8]) -> io::Result<HandshakeV10> {
    let mut cursor = Cursor::new(payload);

    // int<1> protocol version (Always 10)
    let mut buf_u8 = [0u8; 1];
    cursor.read_exact(&mut buf_u8)?;
    let protocol_version = buf_u8[0];
    if protocol_version != 10 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid protocol version",
        ));
    }

    // string<NUL> server version
    let mut server_version_bytes = Vec::new();
    loop {
        cursor.read_exact(&mut buf_u8)?;
        if buf_u8[0] == 0 {
            break;
        }
        server_version_bytes.push(buf_u8[0]);
    }
    let server_version = String::from_utf8_lossy(&server_version_bytes).into_owned();

    // int<4> thread id
    let mut buf_u32 = [0u8; 4];
    cursor.read_exact(&mut buf_u32)?;
    let thread_id = u32::from_le_bytes(buf_u32);

    // string[8] auth-plugin-data-part-1
    let mut auth_plugin_data_part_1 = [0u8; 8];
    cursor.read_exact(&mut auth_plugin_data_part_1)?;

    // int<1> filler (0x00)
    cursor.read_exact(&mut buf_u8)?; // skipped filler

    // int<2> capability_flags_1 (lower 2 bytes)
    let mut buf_u16 = [0u8; 2];
    cursor.read_exact(&mut buf_u16)?;
    let capability_flags_1 = u16::from_le_bytes(buf_u16);

    // int<1> character_set
    cursor.read_exact(&mut buf_u8)?;
    let character_set = buf_u8[0];

    // int<2> status_flags
    cursor.read_exact(&mut buf_u16)?;
    let status_flags = u16::from_le_bytes(buf_u16);

    // int<2> capability_flags_2 (upper 2 bytes)
    cursor.read_exact(&mut buf_u16)?;
    let capability_flags_2 = u16::from_le_bytes(buf_u16);

    // Combine capability flags
    let capability_flags = ((capability_flags_2 as u32) << 16) | (capability_flags_1 as u32);
    let has_plugin_auth = (capability_flags & CLIENT_PLUGIN_AUTH) != 0;

    // Conditional auth_plugin_data_len
    let mut auth_plugin_data_len = None;
    cursor.read_exact(&mut buf_u8)?;
    if has_plugin_auth {
        auth_plugin_data_len = Some(buf_u8[0]);
    } else {
        // Must be constant 0x00
        if buf_u8[0] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Expected 0 filler",
            ));
        }
    }

    // string[10] reserved
    let mut _reserved = [0u8; 10];
    cursor.read_exact(&mut _reserved)?;

    // string[$length] auth-plugin-data-part-2
    // Length is calculated as: MAX(13, length of auth-plugin-data - 8)
    let part2_len = if has_plugin_auth {
        let total_len = auth_plugin_data_len.unwrap_or(0) as usize;
        if total_len > 8 {
            std::cmp::max(13, total_len - 8)
        } else {
            13
        }
    } else {
        13 // Safe fallback to standard length if not using plugin auth
    };

    let mut auth_plugin_data_part_2 = vec![0u8; part2_len];
    cursor.read_exact(&mut auth_plugin_data_part_2)?;

    // MySQL protocol typically appends a 0x00 byte at the very end of scramble block 2
    // that isn't counted in total auth data length, we slice it out if needed or keep it.
    if !auth_plugin_data_part_2.is_empty() && auth_plugin_data_part_2.last() == Some(&0) {
        auth_plugin_data_part_2.pop();
    }

    // Conditional string<NUL> auth_plugin_name
    let mut auth_plugin_name: Option<String> = None;
    if has_plugin_auth {
        // Arbitrary capacity for plugin name. Try to avoid reallocations, but it can grow if needed.
        let mut plugin_bytes = Vec::with_capacity(20);
        // Since it's at the end of the packet payload, check if data remains
        while cursor.position() < payload.len() as u64 {
            cursor.read_exact(&mut buf_u8)?;
            if buf_u8[0] == 0 {
                break;
            }
            plugin_bytes.push(buf_u8[0]);
        }
        if !plugin_bytes.is_empty() {
            auth_plugin_name = Some(String::from_utf8_lossy(&plugin_bytes).into_owned());
        }
    }

    Ok(HandshakeV10 {
        protocol_version,
        server_version,
        thread_id,
        auth_plugin_data_part_1,
        capability_flags,
        character_set,
        status_flags,
        auth_plugin_data_len,
        auth_plugin_data_part_2,
        auth_plugin_name,
    })
}

pub fn send_com_query(
    stream: &mut TcpStream,
    query: &str,
    result_format: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let query_bytes = query.as_bytes();

    // Build the payload: 1 byte for command (0x03) + query string
    let mut payload = Vec::with_capacity(1 + query_bytes.len());
    payload.push(0x03u8); // COM_QUERY command flag
    payload.extend_from_slice(query_bytes);

    // 4-byte header
    let packet_len = payload.len();
    let mut header = [0u8; 4];
    write_packet_header(&mut header, packet_len, 0);

    stream.write_all(&header)?;
    stream.write_all(&payload)?;
    stream.flush()?;

    // Read the Server's immediate response header
    let mut res_header = [0u8; 4];
    stream.read_exact(&mut res_header)?;

    let res_len = read_packet_len(&res_header);

    let mut res_payload = vec![0u8; res_len as usize];
    stream.read_exact(&mut res_payload)?;

    // Inspect what kind of response packet came back
    if !res_payload.is_empty() {
        match res_payload[0] {
            0x00 => {
                println!("OK Packet received. (e.g., INSERT/UPDATE/DDL succeeded).");
            }
            0xFF => {
                eprintln!("ERR Packet received. SQL Syntax or Execution error.");
            }
            0xFB => {
                println!("Local Infile Request packet.");
            }
            _ => {
                // If it isn't OK, ERR, or Infile, it's the number of columns!
                // This means the server is returning a SELECT result set.
                handle_query_result(stream, &res_payload, result_format)?; // Handle the subsequent packets for column definitions and rows
            }
        }
    }

    Ok(())
}

fn write_packet_header(header: &mut [u8; 4], packet_len: usize, seq_no: u8) {
    header[0] = (packet_len & 0xFF) as u8;
    header[1] = ((packet_len >> 8) & 0xFF) as u8;
    header[2] = ((packet_len >> 16) & 0xFF) as u8;
    header[3] = seq_no;
}

fn read_packet_len(buf: &[u8]) -> u32 {
    ((buf[2] as u32) << 16) | ((buf[1] as u32) << 8) | (buf[0] as u32)
}

fn read_null_terminated_string(bytes: &[u8]) -> io::Result<String> {
    let pos = bytes.iter().position(|&b| b == 0).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Null terminator not found in string",
        )
    })?;
    let string_bytes = &bytes[..pos];
    let result = String::from_utf8_lossy(string_bytes).into_owned();
    Ok(result)
}

/// Handles the caching_sha2_password authentication flow,
/// including both the fast path and the RSA public key exchange path.
fn handle_caching_sha2_password(
    stream: &mut TcpStream,
    username: &str,
    password: &str,
    auth_plugin: &str,
    database_name: Option<&str>,
    nonce: &[u8],
) -> io::Result<()> {
    let auth_data = scramble_caching_sha2(password, nonce);
    let mut seq_id = 1; // Sequence ID starts at 1 for the handshake response
    send_handshake_response(
        stream,
        username,
        &auth_data,
        auth_plugin,
        database_name,
        seq_id,
    )?;
    seq_id += 1; // Increment sequence ID for the next packet

    let mut response_header = [0u8; 4];
    stream.read_exact(&mut response_header)?;

    // Calculate the exact length of the payload from the header
    let payload_len = read_packet_len(&response_header);
    let _sequence_id = response_header[3]; // This will be 2
    seq_id += 1; // Increment sequence ID for the next packet

    // Actual payload bytes from the stream
    let mut payload = vec![0u8; payload_len as usize];
    stream.read_exact(&mut payload)?;

    // Inspect the FIRST byte of the actual payload
    // For caching_sha2_password see https://dev.mysql.com/blog-archive/preparing-your-community-connector-for-mysql-8-part-2-sha256/
    // and https://dev.mysql.com/doc/dev/mysql-server/8.0.46/page_caching_sha2_authentication_exchanges.html
    if !payload.is_empty() {
        'auth: loop {
            match payload[0] as u32 {
                AUTH_OK => {
                    println!("Authentication successful! (Fast Path OK)");
                    return Ok(());
                }
                AUTH_MORE_DATA => {
                    // Handle RSA pub key request
                    println!("AuthMoreData received! Requesting Public Key...");

                    match payload[1] as u32 {
                        // Expected 0x03 after first byte for successful auth: The server found the user in it's cache,
                        // so no need for public key exchange. The server will send an OK packet next.
                        0x03 => {
                            // Ensure we read the next packet from the server, which should be an OK_Packet
                            // Give up if the server does not respond with an OK packet
                            let mut response_header = [0u8; 4];
                            stream.read_exact(&mut response_header)?;

                            // Calculate the exact length of the payload from the header
                            let payload_len = read_packet_len(&response_header);
                            let _sequence_id = response_header[3];

                            // Read the actual payload bytes from the stream
                            let mut ok_payload = vec![0u8; payload_len as usize];
                            stream.read_exact(&mut ok_payload)?;

                            assert!(
                                [AUTH_OK, AUTH_OK_EOF].contains(&(ok_payload[0] as u32)),
                                "Expected 0x00 for successful auth: {:?}",
                                String::from_utf8_lossy(&ok_payload)
                            );

                            println!(
                                "The server accepted the auth flow without requiring RSA encryption."
                            );
                            return Ok(());
                        }
                        // Server is requesting the client to send the RSA public key for password encryption
                        // This is the expected path for caching_sha2_password when the server does not have the password cached
                        // The server sends byte 0x04 as the second byte of the AuthMoreData packet to indicate
                        // that it wants the client to send the RSA public key.
                        0x04 => {
                            // Prepare a 1-byte payload containing 0x02 (Request Public Key)
                            let request_payload = [0x02u8];
                            let packet_len = request_payload.len();

                            // Build the 4-byte header.
                            // The previous server packet used Sequence ID 2, so this must be Sequence ID 3.
                            let mut header = [0u8; 4];
                            write_packet_header(&mut header, packet_len, seq_id); // Sequence ID 3
                            seq_id += 1; // Increment sequence ID for the next packet

                            // Send it down the wire before the server times out
                            stream.write_all(&header)?;
                            stream.write_all(&request_payload)?;
                            stream.flush()?;

                            // Read the Server's reply containing the actual RSA Public Key
                            let mut key_header = [0u8; 4];
                            stream.read_exact(&mut key_header)?;

                            let key_len = read_packet_len(&key_header);
                            let mut key_payload = vec![0u8; key_len as usize];
                            stream.read_exact(&mut key_payload)?;
                            seq_id += 1; // Increment sequence ID for the next packet

                            // The server prefixes or responds with a status byte
                            if !key_payload.is_empty() {
                                match key_payload[0] as u32 {
                                    AUTH_MORE_DATA => {
                                        // The server prefixes the public key with an 0x01 status byte
                                        let rsa_pem = String::from_utf8_lossy(&key_payload[1..]);
                                        println!("Received Public Key. Encrypting password...");

                                        let encrypted_password = encrypt_password_with_pem(
                                            &rsa_pem, password, &nonce,
                                        )
                                        .expect("Failed to encrypt password with RSA public key");

                                        // Send the encrypted payload back
                                        let packet_len = encrypted_password.len();
                                        let mut header = [0u8; 4];
                                        write_packet_header(&mut header, packet_len, seq_id); // Sequence ID 5 because the previous server packet used Sequence ID 4
                                        seq_id += 1; // Increment sequence ID for the next packet

                                        stream.write_all(&header)?;
                                        stream.write_all(&encrypted_password)?;
                                        stream.flush()?;

                                        // Finally, read the response (expecting 0x00 OK Packet)
                                        let mut final_header = [0u8; 4];
                                        stream.read_exact(&mut final_header)?;
                                        seq_id += 1; // Increment sequence ID for the next packet

                                        let _ = seq_id; // make compiler quiet on unused variables

                                        let final_len = read_packet_len(&final_header);
                                        let mut final_payload = vec![0u8; final_len as usize];
                                        stream.read_exact(&mut final_payload)?;
                                        match final_payload[0] as u32 {
                                            AUTH_OK => {
                                                println!(
                                                    "Authentication successful! (RSA Path OK)"
                                                );
                                                return Ok(());
                                            }
                                            AUTH_ERR => {
                                                let err = format!(
                                                    "Authentication failed (ERR_Packet): {:?}",
                                                    final_payload
                                                );
                                                return Err(io::Error::new(
                                                    io::ErrorKind::Other,
                                                    err,
                                                ));
                                            }
                                            _ => {
                                                let err = format!(
                                                    "Unexpected status byte in final payload: 0x{:02X}",
                                                    final_payload[0]
                                                );
                                                return Err(io::Error::new(
                                                    io::ErrorKind::Other,
                                                    err,
                                                ));
                                            }
                                        }
                                    }
                                    _ => {
                                        let err = format!(
                                            "Unexpected packet format: {:02X?}",
                                            key_payload
                                        );
                                        return Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            err,
                                        ));
                                    }
                                }
                            }
                        }
                        _ => {
                            let err = format!(
                                "Unexpected status byte in AuthMoreData payload: 0x{:02X}",
                                payload[1]
                            );
                            return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                        }
                    }
                }
                // See https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_auth_switch_request.html
                AUTH_SWITCH_REQUEST => {
                    // Read null terminated plugin name
                    let plugin_name = read_null_terminated_string(&payload[1..])?;
                    println!("Server requested auth plugin switch to: {}", plugin_name);

                    if plugin_name == DEFAULT_AUTH_METHOD {
                        // See https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_auth_switch_response.html
                        // Handle the caching_sha2_password plugin switch
                        // let auth_data = scramble_caching_sha2(password, nonce);
                        let auth_data_len = auth_data.len();

                        let mut header = [0u8; 4];
                        write_packet_header(&mut header, auth_data_len, seq_id);
                        seq_id += 1; // Increment sequence ID for the next packet

                        stream.write_all(&header)?;
                        stream.write_all(&auth_data)?;
                        stream.flush()?;

                        let mut response_header = [0u8; 4];
                        stream.read_exact(&mut response_header)?;
                        seq_id += 1; // Increment sequence ID for the next packet

                        let response_len = read_packet_len(&response_header);
                        let mut response_payload = vec![0u8; response_len as usize];
                        stream.read_exact(&mut response_payload)?;

                        match response_payload[0] as u32 {
                            AUTH_OK => {
                                println!(
                                    "Authentication successful after plugin switch! (Fast Path OK)"
                                );
                                return Ok(());
                            }
                            AUTH_ERR => {
                                let err = format!(
                                    "Authentication failed after plugin switch (ERR_Packet): {:?}",
                                    response_payload
                                );
                                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                            }
                            AUTH_MORE_DATA => {
                                payload = response_payload;
                                continue 'auth;
                            }
                            _ => {
                                let err = format!(
                                    "Unexpected status byte in payload after plugin switch: 0x{:02X}",
                                    response_payload[0]
                                );
                                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                            }
                        }
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("Unsupported auth plugin switch: {}", plugin_name),
                        ));
                    }
                }
                AUTH_ERR => {
                    let err = format!("Authentication failed (ERR_Packet): {:?}", payload);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                }
                _ => {
                    let err = format!("Unexpected status byte in payload: 0x{:02X}", payload[0]);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                }
            }
        }
    } else {
        let err = "Received an empty payload from the server.";
        return Err(io::Error::new(io::ErrorKind::InvalidData, err));
    }
}

/// For the initial handshake and authentication process with the MySQL server.
pub fn do_handshake_and_authentication(
    stream: &mut TcpStream,
    username: &str,
    password: &str,
    database_name: Option<&str>,
) -> io::Result<()> {
    // Read the 4-byte MySQL packet header
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;

    // Parse packet length (3 bytes, Little-Endian)
    let packet_len = ((header[2] as u32) << 16) | ((header[1] as u32) << 8) | (header[0] as u32);
    let _sequence_id = header[3];

    // Read the actual payload based on the parsed packet length
    let mut payload = vec![0u8; packet_len as usize];
    stream.read_exact(&mut payload)?;

    // Parse the Protocol::HandshakeV10 payload
    match parse_handshake_v10(&payload) {
        Ok(handshake) => {
            println!("Protocol Version: {}", &handshake.protocol_version);
            println!("Server Version:   {}", &handshake.server_version);
            println!("Thread ID:        {}", &handshake.thread_id);
            println!("Capabilities:     {:#X}", &handshake.capability_flags);
            if let Some(plugin_name) = &handshake.auth_plugin_name {
                println!("Auth Plugin Name: {}", plugin_name);
            }

            let mut nonce = Vec::new();
            nonce.extend_from_slice(&handshake.auth_plugin_data_part_1);
            nonce.extend_from_slice(&handshake.auth_plugin_data_part_2);

            let auth_plugin = &handshake
                .auth_plugin_name
                .unwrap_or(DEFAULT_AUTH_METHOD.to_string());

            if auth_plugin == DEFAULT_AUTH_METHOD {
                return handle_caching_sha2_password(
                    stream,
                    username,
                    password,
                    auth_plugin,
                    database_name,
                    &nonce,
                );
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unsupported authentication plugin: {}", auth_plugin),
                ));
            }
        }
        Err(e) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Failed to parse handshake packet: {:?}", e),
            ));
        }
    }
}

/// Parses a Length-Encoded Integer (LEI) from a cursor/slice.
/// Returns (value, bytes_read)
fn parse_length_encoded_int(bytes: &[u8]) -> (u64, usize) {
    if bytes.is_empty() {
        return (0, 0);
    }
    match bytes[0] {
        0..=250 => (bytes[0] as u64, 1),
        0xFC => {
            let val = u16::from_le_bytes([bytes[1], bytes[2]]) as u64;
            (val, 3)
        }
        0xFD => {
            let val = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], 0]) as u64;
            (val, 4)
        }
        0xFE => {
            let val = u64::from_le_bytes([
                bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
            ]);
            (val, 9)
        }
        _ => (0, 1), // Should not happen, but treat as 0
    }
}

/// Parses a Length-Encoded String.
/// Returns (String, bytes_read)
fn parse_length_encoded_string(bytes: &[u8]) -> (Option<String>, usize) {
    if bytes.is_empty() {
        return (None, 0);
    }
    if bytes[0] == 0xFB {
        return (None, 1); // Represents a SQL NULL value
    }
    let (len, header_len) = parse_length_encoded_int(bytes);
    let start = header_len;
    let end = start + len as usize;

    let string_data = String::from_utf8_lossy(&bytes[start..end]).into_owned();
    (Some(string_data), end)
}

fn handle_query_result(
    stream: &mut TcpStream,
    first_payload: &[u8],
    format: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Helper closure to read subsequent packet payloads from the stream
    let read_packet = |stream: &mut TcpStream| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header)?;
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload)?;
        Ok(payload)
    };

    // Column Count Payload
    if first_payload.is_empty() {
        return Ok(());
    }

    // Check if it's an ERR packet (0xFF) or OK packet (0x00)
    if first_payload[0] == 0xFF {
        eprintln!("SQL Error returned!");
        return Ok(());
    } else if first_payload[0] == 0x00 {
        println!("Query OK. No rows returned.");
        return Ok(());
    }

    let (column_count, _) = parse_length_encoded_int(first_payload);

    // Column Definitions (Remaining stream reads continue here)
    let mut columns = Vec::new();
    for _ in 0..column_count {
        let col_payload = read_packet(stream)?;

        let mut offset = 0;
        let (_, read1) = parse_length_encoded_string(&col_payload[offset..]); // catalog
        offset += read1;
        let (_, read2) = parse_length_encoded_string(&col_payload[offset..]); // schema
        offset += read2;
        let (_, read3) = parse_length_encoded_string(&col_payload[offset..]); // table
        offset += read3;
        let (_, read4) = parse_length_encoded_string(&col_payload[offset..]); // org_table
        offset += read4;
        let (col_name, _) = parse_length_encoded_string(&col_payload[offset..]); // column name

        if let Some(name) = col_name {
            columns.push(name);
        }
    }

    //  We read Intermediate OK/EOF Packet
    let _mid_packet = read_packet(stream)?;
    let mut rows: Vec<BTreeMap<String, String>> = Vec::new();

    // Read Rows until we hit a closing EOF/OK Packet
    println!("\n--- Rows ---");
    loop {
        let row_payload = read_packet(stream)?;

        // Check for end of resultset (OK/EOF Packet)
        if row_payload.is_empty() || (row_payload[0] as u32 == AUTH_OK_EOF && row_payload.len() < 9)
        {
            break;
        }

        // Parse individual column values for this row
        if format == "json" {
            json_print_result(&mut rows, &columns, column_count, row_payload);
        } else {
            print_result(column_count, row_payload);
        }
    }

    if format == "json" {
        println!("{:#?}", rows);
    }

    println!("--- End of Resultset ---");

    Ok(())
}

fn print_result(column_count: u64, row_payload: Vec<u8>) {
    let mut row_values = Vec::new();
    let mut offset = 0;
    for _ in 0..column_count {
        if offset >= row_payload.len() {
            break;
        }
        let (val, read_bytes) = parse_length_encoded_string(&row_payload[offset..]);
        row_values.push(val.unwrap_or_else(|| "NULL".to_string()));
        offset += read_bytes;
    }
    println!("{}", row_values.join(" | "));
}

fn json_print_result(
    ret_val: &mut Vec<BTreeMap<String, String>>,
    columns: &Vec<String>,
    column_count: u64,
    row_payload: Vec<u8>,
) {
    let mut offset = 0;
    let mut map = BTreeMap::new();
    for i in 0..column_count {
        if offset >= row_payload.len() {
            break;
        }
        let (val, read_bytes) = parse_length_encoded_string(&row_payload[offset..]);
        map.insert(
            columns[i as usize].clone(),
            val.unwrap_or_else(|| "NULL".to_string()),
        );
        offset += read_bytes;
    }

    ret_val.push(map);
}
