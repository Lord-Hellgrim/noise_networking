#+vet explicit-allocators
package noise_net

import "core:crypto/ecdh"
import "core:crypto"
import "core:crypto/hash"
import "core:crypto/noise"
import "core:net"
import "core:fmt"
import "core:encoding/endian"
import "core:slice"
import "core:mem"


DEFAULT_PROTOCOL_STRING :: "Noise_XX_25519_AESGCM_SHA256"

ABSOLUTE_MAX_PACKETS :: 10_000_000_000 / noise.MAX_PACKET_SIZE

Error :: enum {
    none,
    send_error,
    recv_error,
    split_error,
    initiation_error,
}

Connection :: struct {
    socket: net.TCP_Socket,
    cipherstates: noise.Cipher_States,
    peer: net.Endpoint,
}

// Always use a zeroing allocator when calling this function. Delete calls should zero freed memory.
initiate_connection :: proc(server_address: net.Endpoint, allocator := context.allocator) -> (Connection, Error) {

    socket, dial_error := net.dial_tcp(server_address)
    if dial_error != net.Dial_Error.None {
        fmt.println(dial_error)
        return {}, .initiation_error
    }

    handshakestate : noise.Handshake_State

    s := new(ecdh.Private_Key, allocator = allocator)
    defer free(s, allocator = allocator)
    blech := ecdh.private_key_generate(s, .X25519)

    init_status := noise.handshake_init(&handshakestate, true, nil, s, nil, DEFAULT_PROTOCOL_STRING, psk = nil)
    if init_status != .Ok {
        fmt.println("Init_status: ", init_status)
        net.close(socket)
        noise.handshake_reset(&handshakestate)
        return {}, .initiation_error
    }

    input_message : []u8 = nil
    for i in 0..<6 {
        
        message, payload, write_status := noise.handshake_initiator_step(&handshakestate, input_message, allocator = allocator)
        fmt.println("handshake status: ", write_status)
        send_error := send_message(socket, message); if send_error != .none { return {}, .send_error };
        fmt.println("loop number: ", i)
        fmt.println("message: ", message)
        delete(message, allocator = allocator)
        if write_status == .Handshake_Complete {
            break
        }
        recv_buffer: [150]u8
        bytes_read, recv_error := receive_message(socket, recv_buffer[:]); if recv_error != .none { return {}, .send_error };
        input_message = recv_buffer[:bytes_read]
        
    }

    if handshakestate.status == .Handshake_Complete {
        cipherstates : noise.Cipher_States
        split_status := noise.handshake_split(&handshakestate, &cipherstates)
        if split_status != .Ok {
            net.close(socket)
            noise.handshake_reset(&handshakestate)
            return {}, .split_error
        } else {
            connection := Connection {
                socket = socket,
                cipherstates = cipherstates,
                peer = server_address,
            }
            return connection, .none
        }
    } else {
        net.close(socket)
        noise.handshake_reset(&handshakestate)
        return {}, .initiation_error
    }
}

establish_connection :: proc(socket: net.TCP_Socket, peer: net.Endpoint, s: ^ecdh.Private_Key, allocator := context.allocator) -> (Connection, noise.Status) {

    handshakestate : noise.Handshake_State
    init_error := noise.handshake_init(&handshakestate, false, nil, s, nil, DEFAULT_PROTOCOL_STRING, psk = nil)
    fmt.println(handshakestate)
    if init_error != .Ok {
        net.close(socket)
        noise.handshake_reset(&handshakestate)
        return {}, init_error
    }
    message_buffer : [150]u8
    message := message_buffer[:]

    final_status : noise.Status
    for i in 0..<6 {
        fmt.println("loop nr: ", i)
        bytes_read, recv_error := receive_message(socket, message[:])
        input_message := message[:bytes_read]
        fmt.println("message: ", input_message)
        output_message, payload, status := noise.handshake_responder_step(&handshakestate, input_message, allocator = allocator)
        defer delete(output_message, allocator = allocator)
        defer mem.zero_explicit(raw_data(output_message), len(output_message))
        if status == .Handshake_Pending {
            final_status = status
            send_error := send_message(socket, output_message); if send_error != .none { return {}, .Handshake_Failed };
        }
        else if status == .Handshake_Complete {
            cipherstates : noise.Cipher_States
            split_status := noise.handshake_split(&handshakestate, &cipherstates)
            if split_status != .Ok {
                return {}, split_status
            } else {
                connection := Connection {
                    socket = socket,
                    cipherstates = cipherstates,
                    peer = peer,
                }
                return connection, .Ok
            }
        }
        else {
            net.close(socket)
            noise.handshake_reset(&handshakestate)
            return {}, status
        }
    }

    mem.zero_explicit(&handshakestate, size_of(noise.Handshake_State))
    return {}, .Handshake_Failed
}

destroy_connection :: proc(connection: ^Connection) {
    noise.cipherstates_reset(&connection.cipherstates)
    net.close(connection.socket)
    mem.zero_explicit(connection, size_of(Connection))

}

encrypt_and_send :: proc(connection: ^Connection, plaintext_data: []u8, allocator := context.allocator) -> Error {

    number_of_packets := (len(plaintext_data) + (noise.MAX_PACKET_SIZE - noise.TAG_SIZE) - 1) / (noise.MAX_PACKET_SIZE - noise.TAG_SIZE)

    number_of_packets_as_bytes : [8]u8
    endian.put_u64(number_of_packets_as_bytes[:], .Little, u64(number_of_packets))
    net.send_tcp(connection.socket, number_of_packets_as_bytes[:])

    recv_buffer := make([]u8, noise.MAX_PACKET_SIZE*2, allocator = allocator)
    defer delete(recv_buffer, allocator = allocator)
    backing_arena : mem.Arena
    mem.arena_init(&backing_arena, recv_buffer)
    arena := mem.arena_allocator(&backing_arena)

    total_sent := 0
    send_error : Error
    for total_sent < len(plaintext_data) {
        free_all(arena)
        packet_size := min(noise.MAX_PACKET_SIZE-noise.TAG_SIZE, len(plaintext_data) - total_sent)
        // fmt.println("start of current_message: ", plaintext_data[total_sent:total_sent + 20])
        sealed_message, status := noise.seal_message(&connection.cipherstates, nil, plaintext_data[total_sent:total_sent + packet_size], allocator = arena)
        // fmt.println("seal_message status: ", status)
        send_error = send_message(connection.socket, sealed_message)
        if send_error != .none {
            destroy_connection(connection)
            return .send_error
        }
        total_sent += packet_size
    }

    return send_error
}

receive_and_decrypt :: proc(connection: ^Connection, max_packets: u64 = 16, allocator := context.allocator) -> ([]u8, Error) {
    
    if max_packets > ABSOLUTE_MAX_PACKETS {
        destroy_connection(connection)
        return nil, .recv_error
    }

    number_of_packet_buffer : [8]u8
    bytes_read, recv_error := net.recv_tcp(connection.socket, number_of_packet_buffer[:])
    if recv_error != .None {
        destroy_connection(connection)
        return nil, .recv_error
    }
    if bytes_read < 8 {
        destroy_connection(connection)
        return nil, .recv_error
    }
    number_of_packets, _ := endian.get_u64(number_of_packet_buffer[:], .Little)
    if number_of_packets > max_packets {
        destroy_connection(connection)
        return nil, .recv_error
    }
    total_message := make([]u8, number_of_packets * noise.MAX_PACKET_SIZE, allocator = allocator)
    total_pointer := 0

    recv_buffer := make([]u8, noise.MAX_PACKET_SIZE, allocator = allocator)
    defer delete(recv_buffer, allocator = allocator)
    defer mem.zero_explicit(raw_data(recv_buffer), len(recv_buffer))
    for i in 0..<number_of_packets {
        bytes_read, recv_status := receive_message(connection.socket, recv_buffer)
        if bytes_read < noise.TAG_SIZE {
            destroy_connection(connection)
            return nil, .recv_error
        }
        if recv_status != .none{
            destroy_connection(connection)
            return nil, recv_status
        }
        // fmt.println("bytes read this loop: ", bytes_read)
        _, open_status := noise.open_message(
            &connection.cipherstates, 
            nil, 
            recv_buffer[:bytes_read], 
            dst = total_message[total_pointer:][:bytes_read - noise.TAG_SIZE],
            allocator = allocator
        )
        fmt.println("open status", open_status)
        if open_status != .Ok {
            destroy_connection(connection)
            return nil, .none
        }
        total_pointer += bytes_read - noise.TAG_SIZE
    }

    return total_message[:total_pointer], .none
    
}

send_message :: proc(socket: net.TCP_Socket, message: []u8) -> Error {
    
    if len(message) == 0 {
        return .none
    }

    if len(message) > ABSOLUTE_MAX_PACKETS * noise.MAX_PACKET_SIZE {
        return .send_error
    }

    message_len_as_bytes : [8]u8
    endian.put_u64(message_len_as_bytes[:], .Little, u64(len(message)))
    
    bytes_written, error := net.send_tcp(socket, message_len_as_bytes[:])
    if error != .None || bytes_written != 8 {
        return .send_error
    }
    bytes_written, error = net.send_tcp(socket, message)
    // fmt.println("bytes written: ", bytes_written)
    if error != .None {
        return .send_error
    }

    return .none

}

receive_message :: proc(socket: net.TCP_Socket, dst: []u8) -> (int, Error) {
    len_buffer : [8]u8
    fmt.println("len_buffer: ", len_buffer)
    bytes_read, error := net.recv_tcp(socket, len_buffer[:])
    if error != .None || bytes_read < 8 {
        return 0, .recv_error
    }


    message_len, _ := endian.get_u64(len_buffer[:], .Little)
    if message_len > u64(len(dst)) || message_len == 0 {
        return 0, .recv_error
    }

    bytes_read = 0
    for u64(bytes_read) < message_len {
        new_bytes, loop_error := net.recv_tcp(socket, dst[bytes_read:message_len])
        // fmt.println("new bytes read: ", new_bytes)
        if new_bytes == 0 {
            return bytes_read, .recv_error
        }
        bytes_read += new_bytes
        if loop_error != .None {
            return bytes_read, .recv_error
        }
    }
    if u64(bytes_read) > message_len {
        fmt.println("Bytes read: ", bytes_read)
        fmt.println("Message len: ", message_len)
        panic("Bytes have overflowed buffer somehow. PANIC ABORT!!")
    }

    return bytes_read, .none
}

make_test_data :: proc(seed: int, data_size: int, allocator := context.allocator) -> []u8 {
    x := seed
    data := make([]u8, data_size, allocator = allocator)
    for i in 0..<len(data) {
        x = (x * 654546877654 + 8351) % 255
        data[i] = u8(x)
    }

    return data
}


main :: proc() {

    test_data := make_test_data(745272, 1_000_000, allocator = context.allocator)

    
    when ODIN_OS == .Windows {
        server_address, parsed_correctly := net.parse_endpoint("127.0.0.1:3005")
        if !parsed_correctly {
            panic("Couldn't parse endpoint address")
        }
        connection, connection_error := initiate_connection(server_address, allocator = context.allocator)
        fmt.println(connection)
        if connection_error != .none {
            panic("CONNECTION ERROR")
        }

        encrypt_and_send(&connection, test_data[:], allocator = context.allocator)
        fmt.println("SUCCESS!!")
    }

    when ODIN_OS == .Linux {
        linux_server_address, linux_parsed_correctly := net.parse_endpoint("127.0.0.1:3005")
        if !linux_parsed_correctly {
            panic("Couldn't parse endpoint address")
        }
        listener, listen_error := net.listen_tcp(linux_server_address)
        fmt.println("Server running...")
        s := new(ecdh.Private_Key, allocator = context.allocator)
        defer free(s, allocator = context.allocator)
        blech := ecdh.private_key_generate(s, .X25519)
        server_should_run := true
        for server_should_run {
            socket, peer, accept_error := net.accept_tcp(listener)
            fmt.println("Connection accepted")
            connection, connection_status := establish_connection(socket, peer, s, allocator = context.allocator)
            fmt.println(connection)
            decrypted_message, recv_error := receive_and_decrypt(&connection, allocator = context.allocator)

            fmt.println("test data start: ", test_data[:20])
            fmt.println("decrypted start: ", decrypted_message[:20])
            fmt.println()
            fmt.println("test data middle: ", test_data[500_000:][:20])
            fmt.println("decrypted middle: ", decrypted_message[500_000:][:20])
            fmt.println()
            fmt.println("test data end: ", test_data[len(test_data) - 20:])
            fmt.println("decrypted end: ", decrypted_message[len(decrypted_message) - 20:])

            
            assert(slice.equal(decrypted_message, test_data))
            server_should_run = false
        }
    }
    
}