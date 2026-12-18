#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_current() {
        let out = port::current();
        println!("current() = {out:?}");
    }
}
