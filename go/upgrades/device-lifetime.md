# Require a device grant lifetime

Set `Lifetime: 30 * time.Minute` in each `DeviceCodeGrant` to keep the former
lifetime. Use a positive whole number of seconds. The default polling interval
remains five seconds. Review computed lifetimes, including zero values
supplied by configuration.
