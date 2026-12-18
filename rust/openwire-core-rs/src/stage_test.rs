#[cfg(test)]
mod tests {
    use crate::native;
    #[test]
    fn t0_raw() {
        use std::alloc::Layout;
        let mut size: u32 = 16 * 1024;
        let layout = Layout::from_size_align(size as usize, 8).unwrap();
        // SAFETY: layout is valid and non-zero-sized.
        let buf = unsafe { std::alloc::alloc(layout) };
        println!("buf = {:p}", buf);
        let rc = native::get_adapters_addresses_raw(buf, &mut size);
        println!("rc = {rc}, size = {size}");
        // SAFETY: buf came from alloc with the same layout.
        unsafe { std::alloc::dealloc(buf, layout) };
    }
    #[test]
    fn t1b_walk() {
        use std::alloc::Layout;
        let mut size: u32 = 16 * 1024;
        let layout = Layout::from_size_align(size as usize, 8).unwrap();
        // SAFETY: layout is valid and non-zero-sized.
        let buf = unsafe { std::alloc::alloc(layout) };
        let rc = native::get_adapters_addresses_raw(buf, &mut size);
        println!("rc={rc} size={size}");
        let mut cursor = buf;
        let mut i = 0;
        while !cursor.is_null() && i < 32 {
            // SAFETY: cursor is inside the allocated buffer; offset 4 is within bounds.
            let if_index = u32::from_ne_bytes(unsafe {
                std::slice::from_raw_parts(cursor.add(4), 4)
                    .try_into()
                    .unwrap()
            });
            // SAFETY: cursor is inside the allocated buffer; offset 104 is within bounds.
            let oper = u32::from_ne_bytes(unsafe {
                std::slice::from_raw_parts(cursor.add(104), 4)
                    .try_into()
                    .unwrap()
            });
            // SAFETY: cursor is inside the allocated buffer; offset 100 is within bounds.
            let if_type = u32::from_ne_bytes(unsafe {
                std::slice::from_raw_parts(cursor.add(100), 4)
                    .try_into()
                    .unwrap()
            });
            // SAFETY: cursor is inside the allocated buffer; offset 8 is within bounds.
            let next = usize::from_ne_bytes(unsafe {
                std::slice::from_raw_parts(cursor.add(8), 8)
                    .try_into()
                    .unwrap()
            });
            println!("  [{i}] if_index={if_index} oper={oper} if_type={if_type} next={next:#x}");
            if next == 0 {
                break;
            }
            cursor = next as *mut u8;
            i += 1;
        }
        // SAFETY: buf came from alloc with the same layout.
        unsafe { std::alloc::dealloc(buf, layout) };
    }
    #[test]
    fn t1c_offsets() {
        use std::alloc::Layout;
        let mut size: u32 = 16 * 1024;
        let layout = Layout::from_size_align(size as usize, 8).unwrap();
        // SAFETY: layout is valid and non-zero-sized.
        let buf = unsafe { std::alloc::alloc(layout) };
        let rc = native::get_adapters_addresses_raw(buf, &mut size);
        println!("rc={rc} size={size}");
        // size_of / align_of of the declared struct.
        println!(
            "IpAdapterAddressesLh: size={} align={}",
            std::mem::size_of::<native::IpAdapterAddressesLh>(),
            std::mem::align_of::<native::IpAdapterAddressesLh>()
        );
        let mut cursor = buf;
        let mut i = 0;
        while !cursor.is_null() && i < 32 {
            // SAFETY: cursor is inside the allocated buffer; offset 0 is within bounds.
            let length = u32::from_ne_bytes(unsafe {
                std::slice::from_raw_parts(cursor, 4).try_into().unwrap()
            });
            // SAFETY: cursor is inside the allocated buffer; offset 4 is within bounds.
            let if_index = u32::from_ne_bytes(unsafe {
                std::slice::from_raw_parts(cursor.add(4), 4)
                    .try_into()
                    .unwrap()
            });
            // SAFETY: cursor is inside the allocated buffer; offset 8 is within bounds.
            let next = usize::from_ne_bytes(unsafe {
                std::slice::from_raw_parts(cursor.add(8), 8)
                    .try_into()
                    .unwrap()
            });
            // SAFETY: cursor is inside the allocated buffer; offset 72 is within bounds.
            let friendly = usize::from_ne_bytes(unsafe {
                std::slice::from_raw_parts(cursor.add(72), 8)
                    .try_into()
                    .unwrap()
            });
            // SAFETY: cursor is inside the allocated buffer; offset 208 is within bounds.
            let gw = usize::from_ne_bytes(unsafe {
                std::slice::from_raw_parts(cursor.add(208), 8)
                    .try_into()
                    .unwrap()
            });
            println!(
                "  [{i}] Length={length} if_index={if_index} next={next:#x} friendly={friendly:#x} gw={gw:#x}"
            );
            if next == 0 {
                break;
            }
            cursor = next as *mut u8;
            i += 1;
        }
        // SAFETY: buf came from alloc with the same layout.
        unsafe { std::alloc::dealloc(buf, layout) };
    }
    #[test]
    fn t1d_struct_fields() {
        use std::alloc::Layout;
        let mut size: u32 = 16 * 1024;
        let layout = Layout::from_size_align(size as usize, 8).unwrap();
        // SAFETY: layout is valid and non-zero-sized.
        let buf = unsafe { std::alloc::alloc(layout) };
        let rc = native::get_adapters_addresses_raw(buf, &mut size);
        println!("rc={rc} size={size}");
        let mut cursor = buf as *mut native::IpAdapterAddressesLh;
        let mut i = 0;
        while !cursor.is_null() && i < 8 {
            // SAFETY: cursor points into the adapter buffer.
            let info = unsafe { &*cursor };
            println!("[{i}] if_index={}", info.if_index);
            println!("[{i}] oper_status={}", info.oper_status);
            println!("[{i}] if_type={}", info.if_type);
            println!("[{i}] name={:?}", info.friendly_name_str());
            let gw_ptr = info.first_gateway_address;
            println!("[{i}] gw_ptr={gw_ptr:p}");
            if !gw_ptr.is_null() {
                // SAFETY: reading raw gateway node.
                let node = unsafe { &*gw_ptr };
                println!("[{i}] gw.length={} gw.next={:p}", node.length, node.next);
                println!(
                    "[{i}] gw.lp_sockaddr={:p} gw.i_sockaddr_length={}",
                    node.address.lp_sockaddr, node.address.i_sockaddr_length
                );
            }
            let gw = info.first_gateway_v4();
            println!("[{i}] gw={gw:?}");
            if info.next.is_null() {
                break;
            }
            // SAFETY: next chains inside the same buffer.
            cursor = info.next;
            i += 1;
        }
        // SAFETY: buf came from alloc with the same layout.
        unsafe { std::alloc::dealloc(buf, layout) };
    }
    #[test]
    fn t1_adapters() {
        let r = native::get_adapters_addresses();
        println!("adapters: {:?}", r.as_ref().map(|v| v.len()));
        for a in r.unwrap_or_default() {
            println!(
                "  if_index={} name={:?} up={} if_type={} gw={:?} id={}",
                a.if_index, a.name, a.operational_status_up, a.if_type, a.first_gateway_v4, a.id
            );
        }
    }
    #[test]
    fn t2_ssid() {
        let r = native::try_get_ssid();
        println!("ssid: {r:?}");
    }
    #[test]
    fn t3_sendarp() {
        let r = native::gateway_mac([192, 168, 1, 1]);
        println!("gw_mac: {r:?}");
    }
}
