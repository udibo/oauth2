# Set every public endpoint in one place

`AuthorizationServices.TokenEndpoint` and `UserInfoEndpoint` are removed. Set
`Endpoints.Token` and `Endpoints.UserInfo` instead. `AuthorizationRoutingOptions`,
`BffRoutingOptions` and `IdentityRoutingOptions` are removed too. The `AddUdibo`
methods register the instance you pass, so resolve `AuthorizationServer`, `Bff`
or `IdentityRoutes` from the container.
