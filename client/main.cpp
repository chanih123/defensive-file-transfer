// main.cpp
// Main function of the client (version 3).
// The client does not ask the user for input. It reads transfer.json from
// the exe folder, registers or reconnects, and sends all the files.
//
// All exceptions are caught here, so the program prints "Fatal: ..." and
// does not crash.
//
// Exit codes:
//   0 - all files were sent and the CRC was ok
//   1 - some file failed (not found, bad CRC 3 times, ...)
//   2 - fatal error (bad transfer.json, server not available, ...)
//   3 - unexpected error
#include "Client.h"
#include "ClientInfo.h"
#include "Config.h"
#include "Connection.h"
#include "Crypto.h"
#include "Protocol.h"

#include <exception>
#include <iostream>
#include <new>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {

const int EXIT_ALL_SENT     = 0;
const int EXIT_SOME_FAILED  = 1;
const int EXIT_FATAL        = 2;
const int EXIT_UNEXPECTED   = 3;

// print the error and return the fatal exit code
int fatal(const char* category, const char* details) {
    std::cout.flush();
    std::cerr << "Fatal: " << category << details << std::endl;
    return EXIT_FATAL;
}

int run_client() {
    // transfer.json is read from the exe folder
    config::TransferConfig cfg = config::load_transfer_config();
    client::Client client(std::move(cfg), clientinfo::ClientInfoStore(), std::cout);
    return client.run() ? EXIT_ALL_SENT : EXIT_SOME_FAILED;
}

}  // namespace

int main() {
#ifdef _WIN32
    // so file names in Hebrew are printed correctly
    SetConsoleOutputCP(CP_UTF8);
#endif
    try {
        return run_client();
    } catch (const client::FatalError& e) {
        return fatal("", e.what());
    } catch (const config::ConfigError& e) {
        return fatal("invalid transfer.json - ", e.what());
    } catch (const clientinfo::ClientInfoError& e) {
        return fatal("client identity files - ", e.what());
    } catch (const crypto::CryptoError& e) {
        return fatal("encryption - ", e.what());
    } catch (const net::ConnectionError& e) {
        return fatal("connection - ", e.what());
    } catch (const protocol::ProtocolError& e) {
        return fatal("protocol - ", e.what());
    } catch (const std::bad_alloc&) {
        return fatal("", "out of memory");
    } catch (const std::exception& e) {
        std::cerr << "Fatal: unexpected error - " << e.what() << std::endl;
        return EXIT_UNEXPECTED;
    } catch (...) {
        std::cerr << "Fatal: unexpected unknown error" << std::endl;
        return EXIT_UNEXPECTED;
    }
}
