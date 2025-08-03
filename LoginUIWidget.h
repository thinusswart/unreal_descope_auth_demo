#pragma once

#include "CoreMinimal.h"
#include "Blueprint/UserWidget.h"
#include "LoginUIWidget.generated.h"

/**
 * 
 */
UCLASS()
class UNREAL_AUTH_DEMO_API ULoginUIWidget : public UUserWidget
{

    GENERATED_BODY()

    public:
        virtual void NativeConstruct() override;

        UFUNCTION()
            void OnSigninClicked();

        UFUNCTION()
            void OnSignoutClicked();

        UFUNCTION()
            void SetLoginState(bool bNewLoginState);
        
        UFUNCTION()
            void UpdateUI();

    protected:
        UPROPERTY(meta = (BindWidget))
        class UButton* SigninButton;

        UPROPERTY(meta = (BindWidget))
        class UButton* SignoutButton;

        UPROPERTY(meta = (BindWidget))
        class UTextBlock* TextResult;

        // Login state
        UPROPERTY(BlueprintReadOnly, Category = "Login")
        bool bIsLoggedIn = false;

        // Descope OIDC Parameters
        FString ClientId;
        FString RedirectUri;
        FString RedirectLogoutUri;

        // Descope endpoint URLs
        FString AuthUrl;
        FString TokenUrl;
        FString LogoutUrl;
        FString UserInfoUrl;

        FString CapturedAuthCode;

        // PKCE values
        FString CodeVerifier;
        FString CodeChallenge;
        FString State;

        // Tokens
        FString IdToken;
        FString AccessToken;
        FString RefreshToken;

        void GeneratePKCEParameters();
        void StartOAuthLogin();
        void ListenForAuthCodeInBackground();
        void PerformSignout();
        void RevokeTokens();
        void ClearSessionData();

        // Fetching user data variables and functions
        FString UserEmail;
        FString UserName;

        UFUNCTION()
            void FetchUserProfile(const FString& Token);

        UFUNCTION()
            void ExchangeAuthCodeForTokens(const FString& Code);

};
