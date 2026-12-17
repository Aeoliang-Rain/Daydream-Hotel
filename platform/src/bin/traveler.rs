#[tokio::main]
async fn main() {
    daydream_platform::client::start("traveler").await
}
