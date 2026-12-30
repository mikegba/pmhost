class Pmhost < Formula
  desc "Glanceable Tri-OS Good-Minute SLO, XNU Pressure, and Six-Lens Host Health Agent"
  homepage "https://github.com/mikegba/pmhost"
  # Replace sha256 with the release tarball checksum when tagging v0.4.0, or install via `--HEAD`.
  url "https://github.com/mikegba/pmhost/archive/refs/tags/v0.4.0.tar.gz"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  head "https://github.com/mikegba/pmhost.git", branch: "main"
  license "Apache-2.0"

  depends_on "python@3.12"

  def install
    libexec.install "pmhost", "deploy", "grafana", "scripts"

    %w[pmhost pmhost-slo pmhost-pill].each do |cmd|
      mod = case cmd
            when "pmhost" then "pmhost.web_server"
            when "pmhost-slo" then "pmhost.slo_app"
            else "pmhost.app"
            end
      (bin/cmd).write <<~EOS
        #!/bin/sh
        export PYTHONPATH="#{libexec}${PYTHONPATH:+:$PYTHONPATH}"
        exec "#{Formula["python@3.12"].opt_bin}/python3.12" -u -m #{mod} "$@"
      EOS
      chmod 0755, bin/cmd
    end
  end

  def post_install
    (var/"log/pmhost").mkpath
  end

  service do
    run [
      Formula["python@3.12"].opt_bin/"python3.12",
      "-u", "-m", "pmhost.web_server",
      "--host", "127.0.0.1",
      "--port", "8765",
      "--strict-pmcd",
    ]
    working_dir libexec
    keep_alive true
    environment_variables PYTHONUNBUFFERED: "1",
                          PYTHONPATH: libexec.to_s
    log_path var/"log/pmhost/pmhost.stdout.log"
    error_log_path var/"log/pmhost/pmhost.stderr.log"
  end

  def caveats
    <<~EOS
      pmhost on macOS acquires telemetry strictly from Performance Co-Pilot (pmcd + pmproxy).
      Install PCP (`brew install performancecopilot/performancecopilot/pcp-perf` or official .pkg).
      To configure loopback-locked PCP + system LaunchDaemon (copies into root-owned
      /Library/Application Support/pmhost/app):
        sudo #{opt_libexec}/deploy/macos/install-macos.sh
      Note: Do not run both `brew services start pmhost` and `system/com.pmhost.agent` simultaneously.
    EOS
  end

  test do
    system Formula["python@3.12"].opt_bin/"python3.12", "-c",
           "import sys; sys.path.insert(0, '#{libexec}'); import pmhost.pmcd_collector"
  end
end
