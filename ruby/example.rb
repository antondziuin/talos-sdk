require_relative "talos"

def env(name) = ENV.fetch(name, "")

# region talos:init
app = Talos::Client.new(env("TALOS_SERVER_URL"), env("TALOS_PRODUCT_TOKEN"),
                        env("TALOS_ANCHOR_PUBLIC_KEY"), "1.0.0", env("TALOS_STATE_DIR"))
# endregion
if ARGV.include?("--public")
  # region talos:public
  offer = app.check(public_app: true)
  abort offer.fields["error"] unless offer.ok?
  puts(offer.flag?("available") ? offer.fields["version"] : "current")
  exit
  # endregion
end
# region talos:activate
status = app.status
abort status.fields["error"] unless status.ok?
state = status.flag?("activated") ? app.validate : app.activate(env("TALOS_LICENSE_KEY"))
puts state.fields[state.ok? ? "decision" : "error"]
exit(state.valid? ? 0 : 1)
# endregion
