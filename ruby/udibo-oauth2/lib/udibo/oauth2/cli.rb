# frozen_string_literal: true

require "udibo/oauth2"

module Udibo
  module OAuth2
    # Entry point for signing key management. Diagnostic output is separate
    # from private key material and never repeats arguments or exception text.
    class CLI
      USAGE = "Usage: udibo-oauth2 [oidc] keygen | rotate | idp dev | --version"
      KEYGEN = "Usage: udibo-oauth2 oidc keygen [--alg ES256|RS256|ML-DSA-44|ML-DSA-65|ML-DSA-87]"
      ROTATE = "Usage: udibo-oauth2 oidc rotate --keys FILE (--out FILE | --stdout) --token-lifetime SECONDS [--alg ALG]"
      LIMIT = 1_048_576
      class Invalid < StandardError
      end
      private_constant :USAGE, :KEYGEN, :ROTATE, :LIMIT, :Invalid

      # Redirect output for embedding and inject the deployment clock.
      # @example
      #   Udibo::OAuth2::CLI.new
      def initialize(output: $stdout, error: $stderr, clock: Clock.new)
        @out = output
        @err = error
        @clock = clock
      end

      # Return the command's exit status. Key generation writes a private JWK to stdout.
      # @example
      #   require "stringio"
      #   Udibo::OAuth2::CLI.new(output: StringIO.new).run(["rotate", "--help"])
      def run(arguments)
        args = arguments.dup
        args.shift if args.first == "oidc"
        command = args.shift
        if command == "idp" && args.shift == "dev"
          begin
            require "udibo/oauth2/testing/dev"
            Udibo::OAuth2::Testing::Dev.run(args, output: @out, clock: @clock)
          rescue LoadError
            raise Invalid, "Install udibo-oauth2-testing and puma to run idp dev"
          rescue StandardError
            raise Invalid, "Development provider failed. Check the config, bind address and signing keys."
          end
          return 0
        end

        if %w[--help -h].include?(command)
          @out.puts USAGE
        elsif %w[--version -V].include?(command) && args.empty?
          spec = Gem.loaded_specs.fetch("udibo-oauth2")
          raise Invalid, "Missing package metadata" unless spec.is_a?(Gem::Specification)

          @out.puts "udibo-oauth2 #{spec.version}"
        elsif %w[keygen rotate].include?(command)
          if args.intersect?(%w[--help -h])
            @out.puts(command == "keygen" ? KEYGEN : ROTATE)
          elsif command == "keygen"
            generate(options(args, %w[--alg]))
          else
            rotate(options(args, %w[--keys --out --alg --token-lifetime --stdout]))
          end
        else
          raise Invalid, USAGE
        end
        0
      rescue Invalid => e
        @err.puts e.message
        1
      rescue StandardError
        @err.puts "Key operation failed. Check the algorithm, private keys and file permissions."
        1
      end

      private

      def options(args, allowed)
        # @type var result: Hash[String, String]
        result = {}
        until args.empty?
          name, separator, inline = args.shift.to_s.partition("=")
          raise Invalid, "Unknown or repeated option" unless allowed.include?(name) && !result.key?(name)

          if name == "--stdout"
            raise Invalid, "--stdout takes no value" unless separator.empty?

            result[name] = "yes"
          else
            value = separator.empty? ? args.shift : inline
            if !value || value.empty? || value.start_with?("--", "{", "[")
              raise Invalid, "Expected an option value. Supply paths, never private keys."
            end

            result[name] = value
          end
        end
        result
      end

      def generate(flags)
        key = SigningKey.generate(algorithm: flags.fetch("--alg", "ES256"))
        # Explicit keygen output to the selected stream.
        # rubocop:disable-next Udibo/SecretOutput
        @out.puts key.private_jwk.expose
        @err.puts "Store stdout as OIDC_SIGNING_KEY in your secret store. Never log or commit the private key."
      end

      def read_keys(path)
        raw = File.open(path, File::RDONLY | File::NONBLOCK) do |file|
          raise Invalid, "--keys must name a regular file" unless file.stat.file?

          file.read(LIMIT + 1).to_s.force_encoding(Encoding::UTF_8)
        end
        raise Invalid, "Expected a UTF-8 key set up to 1 MiB" unless raw.bytesize <= LIMIT && raw.valid_encoding?

        value = JSON.parse(raw, object_class: UniqueMembers, allow_duplicate_key: false)
        current = value
        # @type var previous: Array[untyped]
        previous = []
        if value.is_a?(Hash) && value.key?("current")
          current = value["current"]
          previous = value.fetch("previous", [])
        end
        current = [current] unless current.is_a?(Array)
        raise Invalid, "Invalid key set" unless previous.is_a?(Array) && !current.empty? && (current + previous).all?(Hash)

        [current, previous]
      end

      def rotate(flags)
        lifetime = flags.fetch("--token-lifetime", "")
        unless /\A[1-9][0-9]{0,8}\z/.match?(lifetime) && lifetime.to_i <= 315_360_000
          raise Invalid, "--token-lifetime must be 1 to 315360000 seconds"
        end

        destination = flags["--out"]
        raise Invalid, ROTATE unless flags["--keys"] && (destination || flags["--stdout"])

        current, previous = read_keys(flags.fetch("--keys"))
        algorithms = current.map { |row| SigningKey.new(Secret.new(JSON.generate(row))).public_jwk.fetch("alg") }
        algorithm = flags.fetch("--alg", algorithms.first)
        index = algorithms.index(algorithm) || raise(Invalid, "No current key for this algorithm")
        replacement = SigningKey.generate(algorithm: algorithm)
        old = current.fetch(index)
        current[index] = JSON.parse(replacement.private_jwk.expose)
        contents = JSON.pretty_generate("current" => current, "previous" => [old, *previous]) << "\n"
        raise Invalid, "Rotated key set exceeds 1 MiB" if contents.bytesize > LIMIT

        write_key_set(destination, contents) if destination
        @out.write(contents) if flags["--stdout"]
        earliest = (@clock.now + lifetime.to_i + 300).getutc.strftime("%Y-%m-%dT%H:%M:%S.%LZ")
        @err.puts "Deploy the new #{algorithm} key set everywhere. Keep the previous key for the token lifetime " \
                  "plus 5 minutes after the last signer switches. If switched now, remove no earlier than #{earliest}."
      end

      def write_key_set(path, contents)
        before = begin
          File.lstat(path)
        rescue Errno::ENOENT
          nil
        end
        raise Invalid, "--out must be a regular file or a new path" if before && !before.file?

        directory = File.dirname(path)
        temporary = File.join(directory, ".udibo-#{SecureRandom.hex(16)}")
        created = false
        begin
          File.open(temporary, File::CREAT | File::EXCL | File::WRONLY, 0o600) do |file|
            created = true
            file.chmod(0o600)
            file.write(contents)
            file.fsync
            after = file.stat
            if before && (before.mode != after.mode || before.uid != after.uid || before.gid != after.gid)
              @err.puts "Replacing an existing file with different permissions or ownership. New mode is 0600."
            end
          end
          File.rename(temporary, path)
          created = false
          File.open(directory, &:fsync) unless Gem.win_platform?
        ensure
          File.unlink(temporary) if created
        end
      end
    end
  end
end
