use std::io;
use std::net::TcpStream;

use clap::Parser;

use mysql_auth::{do_handshake_and_authentication, send_com_query};

const DEFAULT_USER: &str = "user";
const DEFAULT_HOST: &str = "127.0.0.1";

#[derive(Debug, Parser)]
struct RustedCli {
    #[arg(short = 'u', long, default_value_t = DEFAULT_USER.to_string())]
    user: String,
    #[arg(short = 'p', long, default_value_t = 3306)]
    port: u16,
    #[arg(short = 'H', long, default_value_t = DEFAULT_HOST.to_string())]
    host: String,
    #[arg(short = 'P', long)]
    password: String,
    #[arg(short = 'D', long)]
    database: Option<String>,
    #[arg(short = 'f', long, help = "Format to use to display query results e.g json")]
    format: Option<String>,
}

#[allow(non_snake_case)]
fn main() -> io::Result<()> {
    // Connect to the MySQL server via raw TCP
    let args = RustedCli::parse();
    let ADDRESS = format!("{}:{}", args.host, args.port);
    let USERNAME = args.user;
    let PASSWORD = args.password;
    let DATABASE = args.database;
    let FORMAT = args.format;

    println!("Connecting to {}...", ADDRESS);
    let mut stream = TcpStream::connect(ADDRESS)?;
    println!("Connected! Reading initial handshake packet header...");

    do_handshake_and_authentication(&mut stream, USERNAME.as_str(), PASSWORD.as_str(), DATABASE.as_deref())?;

    let query = "SELECT 1 + 1 AS result";
    if let Err(e) = send_com_query(&mut stream, query, FORMAT.as_deref().unwrap_or("")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to send COM_QUERY: {:?}", e),
        ));
    }

    Ok(())
}
