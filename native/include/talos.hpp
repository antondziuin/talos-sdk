#pragma once
#include "talos.h"
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace talos {
class Result {
    std::unique_ptr<TalosReply, decltype(&talos_free_v1)> reply;
public:
    explicit Result(TalosReply* raw) : reply(raw, talos_free_v1) {
        if (!raw) throw std::runtime_error("talos: missing result");
    }
    std::string get(const char* key) const { return talos_read_v1(reply.get(), key); }
    bool ok() const { return talos_ok(reply.get()); }
    bool flag(const char* key) const { return talos_flag(reply.get(),key); }
    bool valid() const { return flag("valid"); }
};
class Client {
    std::string server, token, anchor, version, dir;
    static const char* str(const std::string& v) {
        if (v.find('\0') != std::string::npos) throw std::invalid_argument("embedded NUL");
        return v.c_str();
    }
    TalosClient config() const {
        return {str(server),str(token),str(anchor),str(version),str(dir)};
    }
public:
    Client(std::string url, std::string product, std::string pin, std::string app, std::string state = {})
      : server(std::move(url)), token(std::move(product)), anchor(std::move(pin)),
        version(std::move(app)), dir(std::move(state)) {}
    Result status() const { return Result(talos_status(config())); }
    Result activate(const std::string& key) const { return Result(talos_activate(config(),str(key))); }
    Result validate() const { return Result(talos_validate(config())); }
    Result heartbeat() const { return Result(talos_heartbeat(config())); }
    Result deactivate() const { return Result(talos_deactivate(config())); }
    Result check(bool public_app=false) const { return Result(talos_check(config(),public_app)); }
    Result download(const std::string& path,const std::string& target,bool public_app=false) const {
        return Result(talos_download(config(),public_app,str(path),str(target)));
    }
};
} // namespace talos
