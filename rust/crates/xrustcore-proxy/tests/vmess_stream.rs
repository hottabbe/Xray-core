//! VMess body chunk stream tests: Go golden vectors, roundtrips, limits,
//! async stream framing and replay tracking.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xrustcore_proxy::vmess::{
    AEAD_TAG_LEN, AUTH_ID_REPLAY_TTL_SECS, ChunkSizeEncoder, MAX_CHUNK_SIZE, ReplayCache,
    RequestOption, SESSION_HISTORY_TTL_SECS, SecurityType, ShakeSizeParser, VmessBodyKeys,
    VmessBodyReader, VmessBodyWriter, VmessError, VmessSessionId, VmessStream,
    has_aes_gcm_hardware_support,
};

const WAIT: Duration = Duration::from_secs(5);

const GO_BODY_VECTORS: &str = r"
req_aes_plain 00204715736616749a6e37f5737a987e7f90066c4ce03a58743c5ad1865e9d2d8fba0010ab72ba432d5eca4553641cd673b81919
req_chacha_plain 0020aa387e9b0cb57ca1eeac1a130f2886790d042208ccac696605dfc2aeba70d2fb0010b46d3532a104543376eae468ee5c4e1c
req_aes_masking 87b624404a70e690050d61de7df83dfd0adfcf8cb21d3897bd58f661bed931eda71b04a00c66b59712edc0e686f3fa12b34ab9c337f48dad4fb51daa7d044c7a45fbf944eccb9653142d09027fb16180cffb4a0789a7fbe97989ea62a0768ab4caeb5a489e1e8f3870830213b8eada27ffce080b56dd48296d7f6f161c4fd9a2af0894724761abef2ad5cd3fecdd97b3598746b6614f57ffaa5e605f36ee2ec3cf4fd3e35f3aee217e910518c7b13d26cb3d2322476bdbc1642d5a0227dad08a4a078527a3f5fe26a234c756523e03c345aadae0a80def6e91b6151bbfb7a5270b2dfe8e960a1a74e39d2d82aec813aec5da7db24db2046e704bd2348a8d7f1d80196840c8058136c512ea4af68d5e72472c3a89639915127ade9c435748f95c6ef08704053ef22ee11acb231a3a13c9d2b48eb24573881fa095ce844829fef8eec56ceb40035f5a4015e45fa6a64c36909a374f1e8a030851e5634875211250dc52325d922c2f2e6e7594941cbc94aff7cec38306ddfffb980af08dc1a7e9378e1da760ec0f5fb4e8406522a1fa1d52486bba8631034c948410a5a0b32e60e28722a3ccd98524be5c1441c50280c29adb6c04763877aba593a7a9cde1f46bea357d36f175e5d423c6d7a0ceb5d11ef483bf49a55514a0477529b118a7ce55b8d3863983c0797661e47d3ec2e0fc9b6ba9005c40b307005f4c9e275b5cc5bf0413684e0c8266372c6c9b0f70ce71915f80fed52ad0f8893a859d43c80bc02384474d6bae26e83a22c717a41d7818387d9405abbad1459bfb7398f0943993bcae8aaf64948c6b421c5f3214c85f56b27b527a9da75ddab9928d1a54be3d8ecaf9b5fda2151d973c2f0b50b880653df61f0cb296c631c817d709f0d70d7358f9195ab75b420ac0a43af01d85403eb900cb6ce32f6da3f6a24410026a25133832059ca59f992cdcefec266a46bbc4f4e340ef079fce8a0f853c738be7d60a615e2aaea4a1255fa8153748d0af5d9bd4acfce190bc7977ea0da7f683b22881039fd2f374de591cfec52f09f0570ec0702bb7f2459f418d2318c9ff02829d1f3715c75d8f8c35179608bf9470f53a52d604a79310a6968aca2e882c94cbaf80c0a49f54baf2223dde9ba8dfc222c1ec4bd52c15ad73a2f7b212f546dc875dd3016cb17cc991b55bbce7070e4196b6ee7d19bda5fe1c0715de43969ca125799b351a05b188abd4459d8b12f125dc81fc4b2320c924a7862e41a0017dc16c0a4d408e7518b628741f22c27342520f85d485717949cab17dd2b4291a39be5d9ce030ae17a86212fe776340180677644c0838f5597dacce609f6bd90b4fd86e981b668118e844b7af3817c048530513ea53d11794dbc545f5ba03000def796aad04c66673332d75b8d26ba534283180792449d3146f46a8659b39c74420814cde0a74aabd637ce298dac0ba527288ab25201230c99fff5d3dda7104741d7dbb42cfb80fd59d54105777134c863b5cac1731c0d4952dcc7b79eff7ddccf086b037f3c5ac881d783a6562e8fe94e9ded72fd8d57f168f6cf88af81850de522cd56f94a840e6cb843f66c0f84581ed52b58a7e2e56f450f274091641f8fee576373f416b82720aeb80fcc13433eb1ee42b7ea88979bc5620c9e7a0312e6c55c3faf07e6a097da46ce82b00f042eb85eb42dc043ebfe8ca59dfcd23d061c9e2f70b6ee0a4f904e9bab357fec17d7a8bcf405fbdfbed0f3889642a6fa266af599f42fd2042490fb86a7010f054f0c982f60ad7e58d489cb21f7c3fe6475264abc0fa8129d965809453a247eb657720585424f9beec175bcd0ab959136d51f8041f13bbd5463d4e9a3b29afb30c67cf7efe1e9d0e5a2cdd3836e1960cc975b99fe07a7db31b1c2ce4a23f977b7f3de62a0d54352b31550283daf36a85077b472251651585410c45c4852120e29299f04a36e551728bfe295d6b0f363580197df1a62d1499626f286d223ae4f64455ab1e064b5cff86920109503bc2f5c036746e74a884ece27e6d5cb54a36d691ba196507733afb17bfcff0ae42155b90098017874f7c5f24510c2cac879f2b7ddb9f6beeb11df5fdba25dad511cdc04ebc21287cd4ec457f471cf8b64265fdaaede162153a12e57cd0e35c331bc3615c9db59479f4e51133d3afb65eb5ba1a9bec6c7c9634c5dd54623fe0c1256e3f49dafba47cd1f3508045ae02650d5279ab76aa6f0877ac65b12898ec26afc20b9a1bb1c9c12aeb69bbca6cd5a8d11f23f968ea1a662700018c250678169fb94769eb94d15a70ce841a3d80f89e7cc3d5a156df66b2f368b18f0c173f0a6a1724996b495b8c9825c94ab97e224bac2d7889e696a6838cb0c2515c06be72e0955af19da0990a8a618a29b46d0e9789943004b42e41e8cd2f8221846756822b2bcd7c601346abdf29c927d5a6b242ecd832f0a19ea2b0c51a444deb04cfe227325ecd65b12fac14dc93cf22e000d264dd0047361e9202a462deb4e73cdacc5ea140c8a809e734152f7d952ae60a2b598e9b3cf06b3e6f936f23d201318e31b45b0408c34da95c46fe13191a3939dd96a792dacd4f5b843bd142a1f6b2188e54f60589b5b95a793b9ac2c8c5b14a7f57fa848c7f8b23b79c492996330b4c840228e065bd283a0aa64fb92aa6076816f3155361aafee0b71096ac5120a7d155513aafc8ee51fea593d6eace8c56b97e9aa980820c3123ebbda0d95bded6d48460632967d3b7573e9d11960c58999d23d2c1da77e07d648c668b5e87aba9e95b1a1001c591e9f9434c6ef9b22d38b807c2282d8b35e034ea808f1d96e195452984e3081ff96968bc10bc3828d080305566d742d846810b3b7332c054d242728ebc7c3384ac9e08a29c15b6448c7f0db342051cb83fd915f26a8a29f17d7b97178b2eb88f75d429d8714040c2b0def658a9f7b639c4ca0cc3feec6e1caac0fa56cd0e747e272178438acf8be89e8a9d9850a14deb54a1b32e3796f0c41dc1c80cd0fbaeb90cbf0acaf38ed90415120c5bde7e5a477d200fda0a80fba031bfcbf76f70afb5cd38b5f4f1308714cb7742dd3936b84114ec7334878cb449a8248388a2d2a457f4144ecd876ac5432aaf02692f8de8924fa4c63838248b7b1a3294c6220417fe62cee8f49c470cc00336513e96c35cd788e6fc1069c0a8ef547046f9ae5e0a9a3012cd404368967e8cf5540b0f1dccdd05cd8a14e404be1e46aafbfd3a1a8214427ebe350f6e60868806de4b1796e57241a79e62c3be955e519e8fdc888f75aba673055147a56409ebb242cd42811aa21da4ac3caf3c59c043dcdfbea893639a77b949cec42060ef2a7a9d5d1618c9be091b3f1c80709d3ce18bcefb514345c686a6b0292f9ab5c0f9b692aee33a9f578756d0b75eba331db5283c169e3eb18df4d14771ecf9746ee6c26b5b5dd41acad36c84e49d4f3f828e5dc1ca11ba3c0c70ce13766728ba0e24e0b5415bb6386eea7be38598e1487714df0165a18c293c2d025eb664af2023ae479fa939f6b3252048f7a1a6045a85f909ff6b58a8c912d6392a11bee4fa176c6397e78c4101628d30399796513f56f7b9c46fe05c7d9f7a368ad5149c24a1524d9061bc3393d9a6e9a89e0cd4c28bdc9f81fb347fd149d38899ce9ee50b10bb4e3daa1f072477edbb5756bf2343941897d5d38ee0d48e5a53613b83eda38dfa35d233a6f3fd94760d016e349ec2d152ef877dd2424b07d7cca79f6b11d58e418dddc309675484de6cd7f59b9ede55ffe9b2156823243fb02c8e2429f6f71dca946010071afa6ccb049457a0c164eb92db2b481e3e67c8e564e1f9b7362da067346cd1ed801e1c30fbb4e29e7d6d0173964bd543b57f781f61256186497d4844d3d3722eb9a3325ce86b3033092f0a1ce639ee66645a86e1121a70df80941175c17d6bb33ffd8b6960c3d137c5db281bb51bdadd27a99915d2f057daf85c74a2108e379b125ca95a03efe755bb66848811cdd8b3a819e9034d4e1b155625629efe189f40ea964a08694c3056c870552ea4f51400b02316077f126f68bb4ad4fbd23083b31c8143ebe643d4004286c5c8cfc5d13365dfab39a787c41f159da4e3468aa5a7339acef1f6e281fbbc1c28902a7691050123f05a61aa7308507d4dbb6e2d065c62da37518caa377f688594a330ed50c39c44065ee4612d46a0d3eb47687f9110126939cabdba482b2e55d0be7c97ec9c49ff747fe4e9e12652fc72bbd62facd21e65b7e1602dd9c633ba334091e0d2b1f987d3295be3155394dea6f435ca4f2554cd96e3484ee9905c90d1af9424a90b6662eca24acb88b5230a4e44a7c7382d6a319a4aaaefd49de7dea0851bac241098645aff2c934cb4e9ccb630a2cf9840757256945ca46a27032bcbc67fa019665996241b96fff8cb41df0504e7a61d948306bb886c82ae2e431681aa3d8d97af10cee0194b8f7a204122427f5663d7e5cb9beaa7e3da48d8358592580ece29032f5480c0ae3a0e96c8b3c59c8d255e10237d42d23cc8dbdd345cb2a91b863c57db5fa36badb52d88e0680536455b8f29ea3077d4ef0de3cf64c3a749c1990edc47a09665f874b2489eaccfba4be89ec37287ba3f9ecb97f41d8030b28be7cfa4bd6beab9b3ccbd8c5009de152fd2fcf4ad0cc64fd5dfce6545780c765765ba6c215d5fb988e13d87e9713c3a93801a060d7e7e8989f28b73d17dba274d3bb9edb19ac129d67ac299abb53f7ac2c9005afede201f7b4787fdaee7d1205518dd1669c9c38abf790587a6eeb8a3bacf12b00d0257d442de0361cb0e6aed1fe42472ff6911aaf35bfa35ce24177181d0802e43ba70262b8f11045cbe1c5b05a30ad1725fe469f2622707470bd17d1ae29e55040acfb51945d53f150c25bff2fef139fd354d3f541fe75df26ffdd190b9349c641ef6dbccdf020c968be5dda949e8576f7933da31364e9f2b54b949159e49c3790ab400bbb16800c02ed8621fa86f52a9a658977380aaa0919bbd4bbf40a4993052d24521b183d539db45c9236e11a4f420fe5a56ebb4e36e26fe9ae162a872e54da71e0f038ac26007a28c7d253d1f898dd58dfc02cbad6b5544b17f6cccfb016ddfc57b5b1c483111735bdaa223e95289fa535958dfe7e20773f59d63743b3baca3f5d268b1d84e214ad27f53fa839e5d7dabd1c5feef79b94f6595a370df91b61b6bc82d0ec3e0842c8ad4d2132e40194bbf9d2051a331f76184d1d1d0bd1f3cefe59fe6f803465835070a24e8e675d7cfc0ba5c6f021ab5aa30346989447de5d6377146baf9cce18aeaabb3d2d0045da56c8264f088aae5521039c0334f783ac6519fd21b769a27bc2c71736e31d6709c3e89741ec535f6f66f5364d174ea411640036c9c8d871d72de56e9b857511190a20251f1056d4ff093456fb93d3ef03795593f174fb44fbb433468e715c32aeb25e207a6cbcc3d0c504443fc462cf096e47ef569a47ce053613e074241d75522f4cf6113def7364fa32af3c2ffbe229ac4639f6bef66c746ea67ae14f066f59c88762dfc2364c7bd2fccd75e6c43d70f6905525f08b7ed94e625e833877654cd88d75b50d5be011241a870b5ea7b3aeb4f8e3a31663df13b5e039ba068f5bcb17b462f4b0f6c6f465d4639ca33d05930d00617f3380a0f75c1264a6461a128f6e6cf4ec9550da1ed8f280c07ca8f265ad76addde8953a5e605082241afdfcf051b1c431bdacf59a00ebc7ddfb9ab68a1471a0b99e8fef31aa2725c57ca1e004e6a4db1fb719a1766b25aa190fe196a17579d6edcc4c557264a94d510b27e51620962b935196f83b09e45d445cfe80240e6e463131e0087c3f079e7883de1d4dfbaf24ee788fe68ae544b6302829fe4c485ccde05fbe4f77a95fe205527dee22eb8f1b99c5aa72899e7747159ad908aaeb599de70c94e7c871ab07b665ac3b76306a8bdc94c5fc4c335976f8ca96a1cf3fbaef19d9771a0ee474fa11942a257d9d0fe8a2e38e4e2fb157f526813068059db77c0499354efe35c3ac2148955488cf190ca94de50b7a045c0abaf6a971d3077ca8cde416f17664621b9db3cd42f90e6645cef1ee3af6f8c50f3b18a2ef50943f9029760fa338e459621710289a9096d480561cb1d4448907b401cab8bd815ededa553873c1536f7d3d4a862b2e7dc6dd589050b875f75bd9ab315cbe235dad50694fc3d1172749d47b7928270b57cb35218b03cb7a2437c3165e2ce032a207b1b64036997c4b919beab4b8c6e23af620afb07b47028dcd1fbe44acbf1de7da4d09c3867242828c289d28cc1cbc9ff8be7e2380c1d740802a41cff6c959a9f14d3c5c9de74a78448d9469bba62edf47ec8bf5b920bf77f57bb7dba33da1741a45bb638d0832fa62c17a5f31faf72dac8c6b84d41772f4d112f8c5c44003b7de9212e60ca79c4b699e35af1b3e5f2434090c4f880ff9c801cd4b50e907d64ef59c7cd50e6b7f0e3e441ec8e417ba75c42314f04db931c53e6cb6c7b818077b53e0f3e2db33ee4dafbe08bbee7b01864e0caf5d2ef77d14907ddbb8856d3bb74e5bd66115a432837cb7d7883d67141cae4ecd805fa01f53078bc20efbd49e0e82e35e835e23d5a5ff97c1cd11dc07d6f516427961894a5fdc06cb93576df26917547b3ca70b6587a95446beb1cabd29e491c27a3aebd7ad217b4a670bb6f913a893e9cbc48f6c4229517e9682db581ef1717b6cb13202d2721aaae4a45ac423931d8afa595adbb1655687901df0d0a816290f9f9dc2266c244e9f9090dcc42c5664fb1c31e5e36c84d64dcc187e4c0bdb7c3ab28fd067a7d8d4f40f9f9f32bbac5152035de404fe89652081efcc87fcd88c2aec822a18dd5814e5b5871f22fa869ffc09c83a140db675700e8984a9e64a1ef1a26ce74974407483d8dc99cd0241ead8e1c5941b46b4f6690a9d7ce6285c4c613bdde0e6b7bb7d83e8ab6e0461211bb1f14aca8f8b4c811c9c67265c31a7e9d578dcd92bf20dd7836564945d345eb3dee8b4d700db16c0f6ebac7ab90a3a5adf4320cc29840f6325496e68f0a480880707aa4e70b83572a820c192a59bff2ecd1a566b207319bd17e43c71e5701ae7d228760b7defb4dda065bc800499818c3aadadd087883a82fdaf31378120fbda205fbefc7ad3923eb0e0ad85b2414fe0934cc95aad33b80fb0c5e96657d4ad6830555a16de25cd1d4a73362b1e6b39c65c314e64067a0b6379b09da3bca340fb75f29c72ebf21620fe26a757e455af90f888869a8004e15cab5f574e4e0521a0d1aea2470b38e0c60862c7b5c96b210297dc1c78fa44c3cb528d414e2ce396b9e73bf64cb28c819f222536e9f04a1b383760ad3b88afa6e3e48dea417e07b9737a109819fc4964130fd34fd8e2a25b3d34d11cfc191e0898f518928d0995f3922722f116ca715d61087ff6ed5851a51a35f81a297858b76e4fdff572625506d0f007045204801ce746cb21880801f28859e7487470eafea3e49e4ff47ba5f09c58ba1e4a53624ef5276ec2e9975ce6cbcfd54f50d2b32aebf55fbccfc5017512a450cb9d028f7998749c656a8a93eab55bd6bc289bbd5c74b628436feecc69f3b0d5b5365ad07d37ed75c37a502ea9ac51aaf2ba7cdc81ebb1fdf6b7ccf2d422888e34da83573710191fc3b866268cd9ab801db5e1e5e2a56968933ba4e926c21244e6424c68bcfecebe53eccb73071316c3f5aca2e23ebb9b1222d917e68cafb054fe119d876ad272e513c081596e750b475fdfd46ef598e9e8a80ab67eb10433539c0b9790b56d0d17f0c1e265867508fe5f3f8a67d5360ade56c231e1bf4f629a806fe05a12e7b4f09655a6ec410523e90b83b0520b11a8589280fc2605cbe699e674ac4c0a3c0bb49a39fbc24c34720339553e3f92b4cdeb84c21d91850830fef13da40f806538a56efd93715d2d2b4b7c354d8b3f7339b1f6502efe5244b3a470ed01804dd7f36c7e7ca93bba815e4cbc25f9905a6cda293a7b2dece8c66ff5899c6c4481c5a3b568191033243129c5366ec60cfc7dc9f5bedb47280b1f097a59cca9e5638108994df21f541b7ee9687ee6555eeb460f983598d3831231661c16eb216c61a826824aea9065dc2f5e90c4832f801805e74de787f864c60ef75bd3b34813bf3a86caaa5789e3c40d53d387c22355198758c43c3cc38ef66a72af363ef705a09cdaa4003aced7271a841f7f3a312a6e7ca8ac6ad3023e87f24c12ef5713ecdda12cb6a0f84678b8657d677b1fb0a2a833786d9bd3a36459a9377c7de3634f957190b88d740857d0faf51d50ecd76cea7592d9c7794685f2d531711ebf0cdd0a0f96a87c22f4d11da82d518a0beee7e895f61fd9759a8b8eb06085a20161143b924820bb54612f4fc9290cc5b0b257aa0029a6e89c8f8e4506d89ad5eb6c6d6a9d5acdbb05b67975e4c75af4888abbb7b680b90dd6eb08e96ff9ffcb2ac1b55d55bc7882e0911b619c117552bfdbd91e7f282aaed8b899fa3ebddc62251907a4cb35556e1d6e99db41347303c3e0f3cb8980440a36f60855d2fdc9424b7bef8f57aabddbc22bd2f6094db9404a1831f0791edf6074f412ede141722f50a815ffd3f6f0b97d0448694d68a3c64dbcf1445e1b1f0d9dc87764ed63f1dad6f251a4bcdaebe902fbc31d219b0094506c5afcf585f9251e440166235bf8d6818b58fc38d957c9dcecf44ef78ed1a2a0d2f661ea1ac4e1a0a745793fe4ce85b9bed10ed02d36352190b5b6e60dfdd10f8ded7b6e8a2c1ee71ffb6783d0af86ed376e14af5c281dc7300741aac39acb2a8226b3deaceee9b7740c2aeb1ba33b09d40e59b247f474cb463b43f5bb5e2133a260df294ed8609abf77e18d8a814fa004f296b370e19fbfc141d712b3fa39b8b3bf19ec87f94b61d6c988587bf1693e5579e835f55677cb9d9a3ba17f05edbc90c1c0b6692d016869381f52711f94fffb58b97b305f99cb6c6bcf65d2ef52c1414b9a4b3e560d9423f543c0b6dcd5e2e088bfc07840c9a5a4cf89e7c54319f56974c5d2b1185af94af157a7e2a324d2bfe05f53cc99c0b5f6c3365acd31bdd48cc28a3d1a028ce3dfdc90d57960eaaf8f38f0d6c3401338601a5d79161b8bde13e184a92e5b2437636ee4fae7185af0c77b0ed16bce0d12f31af68f548bb35b20528eaa00447d9e14a666d8a2bfcf8427311ffa98df1e93a204e68e44f648384814461239acb3b6aaaf94692bf633ab9c84d65fd2ff53be67b5eb1e5b7db9e30bba7c1323ca7295ad6ddebbb7e5e1cad70ce530dcec420bcffe6a840371c9c7b0e7d94a9e7ade7deac4de184df0364fc946f56b467af9f7fa74c364fa1e4a1cc6738a41e36ad4f6e6aef5cc8e43c6120621bffe3cd560de0a1c31a5e67a2afe2574760df1abea3b994ba80f3b04b39fe9d68b1ca9eeb7625c34e6db0e7fd9d47478dc91b43187330f6c554ef9a08e51f530daecfdd8cb39d31a119fb68b711d62c57ea8b3efa15021c6677e1ac20a868d402696b42be9bd042deb2d40b1a6b977c1b9babd1539a95dcd2b9a9a06adada462212145728e6a9a6d1f66d3e072efa84f0bd12ce0ab91a9ce55abafd926424573394fac9f1fddde6e84fd8f3abc33361552afa8a672395bae39250d5b1a94ab406b1b1d60e317d75ac43e7942687430ab2ab0f12489a989ca0dc6c7959d4a9452486fbb547da330c43e3676b4775c318653221cdecae46c8581c4e86b481aff23d3fbb859dcfc9512f0e727f234c19fe24efc1039e90ddf386037073061110d676b6bf13d9cfe7e959b3a8f5832e4b460a24fc119b0ca9b4dd4b1c91840ed89f609cd18c7106ec94d9ca28136a16d796d4674ebc108eebd37e53b98b2388ab86e4fbfb5fb67010ef64540897169e382c206511e2645e22babd9b0624176c3c8f9c558279503c1e7880656a1da9f509af69dffa89c2da5bb6f7259fc1b3725715e4b2ee00722d4c4c7e165fd237a26514c71358bfe7b01005e37068e23af5d286ea0e3d0ca76014d58550b1d88d042ffc8cc7a00cbfc0314481eaa528c80a6d99ee6244adae927098af3a391a6016f08d1c49887b6ca252cdaeb99a2af8012a54e198b0438e6db130bcb6339f6af8786e09a79e4a0a4babd8135ed61e84d48ef0f742968b7c3f169f55e8422320df43cecc51f2831ffa0fe3af7342f54d29cee7d10003b9820378572bcc953ec78260474164c769d6b3b5cda503308221545956ea9c8bc2b072c4278ffb0d0c09206205a5a4165c4fd778bf04a619acd36db8ba161e727ed9b08edf8051b6789139ef873691e0ad158bfba5dc85501ced7e1b1624e0b99a663664b29478c51e3452ade594c7f4b53a0f5b2d89eecb2e0ae9271f57349c085b33d56198b56b03ca0e6fd4c9e200d9600019506e69bbe200724f9d8b6ed54415ba3160c7a103736347a2d526d300eefd8e0d22cde0645649adac49d1359bf28c912c68390b6b28b35dbe2ee8ed035b5bb7843a2579594518e4f28780578ff0cfbe1c78f96965286b4dea8e428e006d1f6e1e22e55dd8c5fa8b5b4aa02e588e2a4b6ad1eb910b032ca1f193f4ee87da2a1624c0aa82a305e13ad72ae05d2c74d36f4781bcce98e973d15f2cc0890f55d3ef927b90a4969034700ab875a8e600376dbd882d00884ac57c3e6862e113a8227cf2b3572949cd148953241e63e41878303c1acac8ce4e117e5fa00163eaaf7d061bfc9bb393f9f8d83edabe467efd5625e44a5712e27ff927728994b1c9f23da733ac90f625c4ba098c8c46becb67ee2806e405b76164e94e71c5e7c90448aa21cfc8996462f9c436d6bdbd12068d550cd53a1c1c9ca314c2db4e5658318326750c0b34d899e8ed75f4bb20f9ad39e759fe04e852c3d9f1f711441a0991a5891cdfc36100d6f723127755233a5e73bfc5233760050c071786ce8a36490d2c3a1140c4372120d8ab105c5cada11461e97f9c8d8f9d44e0944e2012b7388e19ca5f2d2e54c0e56ca4721612fbfdfb9129842a6e1eef7cc869bd9682e4b1d1be7ea7198250043632a3d40a8dad193525785dcc67258b55a683c87345225aba574c1ca8f81225645be64bbbc68f4fbc7d2624246ca50744d823619b5f5713423bc80176bbbc4907e484ea068ac56b3e06bda222fdb73ff20218bcf92f81046dd98535da6235d9edfbe15872383dea4facbd3c87f6dcd26859ae70610920b05c1a56328b824326793552ac438f1c64380e1d59c82004d2fd6abccd6a59ca6f77142b8f7d4e63d8524481acdad2dba7b9a7ed141214324b9252a8d510e51beb4e82adde721e09eb436fe78de4915a36e11386b8047a83fb2e207e03a5ed19b44d0a57aa729488e23dea0e5bcbf93d4e4afc17460e71cb5306feebcf29caf35a5c310908efaa37b46fae44e4ab12cef47856a668be8d302977cf501d1883fe3e73ed3deb359b8139d513803d4aa5476b085bbf352adb24bcde3a50fc9458aed12939ec8d86cf3cb0f7d2ae2fd38bc7171c2cd933d1c93d7147e71bceec7eb95791ead84478ae93430aece6a8b67cd280abef59154b21eaf6f2bbf136aac19b6cd9196c9b723f07416e17ea6651bd14abbb38fc7aa77819178cc710dc998a67d6adeb1be1c86e5f0555a92ba082de95382e00006d5edce3d334b54ffee35be9
req_aes_masking_padding 196d5f117b6e1c30cc613de2797a8a706285fb6d73802b6dac45a56aecbbe3977458fe35403e32382a80915c45c665ab72ba432d5eca4553641cd673b81919390f37f958
req_aes_authlen_plain ee7079f06495b66e64e3ffb56f9c75063bed4e056b625938896d72f66c3b937f4a73fdb8ce7b4046533c3b151d35c2a02c8c234228807901ad91e836c0dd5e95f5afab72ba432d5eca4553641cd673b81919
req_aes_authlen_masking_padding ef4a3040879202a23de334c2dd510424625224404a70e690050d61de7df83dfd0adfcf8cb21d3897bd58f661bed931eda71b04a00c66b59712edc0e686f3fa12b34ab9c337f48dad4fb51daa7d044c7a45fbf944eccb9653142d09027fb16180cffb4a0789a7fbe97989ea62a0768ab4caeb5a489e1e8f3870830213b8eada27ffce080b56dd48296d7f6f161c4fd9a2af0894724761abef2ad5cd3fecdd97b3598746b6614f57ffaa5e605f36ee2ec3cf4fd3e35f3aee217e910518c7b13d26cb3d2322476bdbc1642d5a0227dad08a4a078527a3f5fe26a234c756523e03c345aadae0a80def6e91b6151bbfb7a5270b2dfe8e960a1a74e39d2d82aec813aec5da7db24db2046e704bd2348a8d7f1d80196840c8058136c512ea4af68d5e72472c3a89639915127ade9c435748f95c6ef08704053ef22ee11acb231a3ad250563ea5d0ebcac2324d020c0a3e69b75529f2b9199dcc2c8a370c4faa984eff0c50a38cc89156f629ab72ba432d5eca4553641cd673b819196e0e5713333f
req_chacha_masking_padding 1963a13573940bf42abceabb0d5609d5ace3ece6c24f755b2c8ba036c1e224def7b8b7933930cfc665b46d3532a104543376eae468ee5c4e1c9c8a73e8ce
req_chacha_authlen_masking_padding 8722c745e455e374bf2e7eb828f548a2da38c96d478dfc51e3c2b8871491aaabf3362be3e2e9046701677ca5a29e34511cd537d7675cfeb2f2f2d33a22123cbfd7d8287db1b19e447cf8f99dcd2715b733b9a8431f3c340073556c465f334e7aaee8e1208e5ddf785292b23b144eefedcf8d715da2e03822f136bbbbc7f18a05548f759d18881b6c35283177bdad9a896ff43d76dc2d8da5a763675aab68063b8753a4a233123f59c90135296a4249992e47ed3463579c0c8b245c32899780d7add42a69020e477a50f6a972faf45337a2f88a487e2b610202d5d8ad64f795008e00936a19bcec5a7b60b7ff75641fd45e6d932cb5e5ddb6964e5884d264caed42f2890d4075ccbf27b8a50fe1a0133b13f31916988c2e010ef67758547fa8863e388d63263297aa2618561b83b869a5ca883c3dae4a9fefaca4c7bce9eb8ddfd620fc4e9a36869c638350f4dc4086e1fad330830681fb56d9d61198da08c1ee8e6f6bc24ebddcd1b46d3532a104543376eae468ee5c4e1c530a4cf54f03
resp_aes_masking_padding 93cd8ef458509cf02f595751724de98a52bf311b22d3f293c2b4a9f89488c4dfaf63d0b6f910a69e4fea04a70dcfa78c103b01e6910ced63f7a13b6e912b942b5bbbcd169f618c30135a4b2a7310ff3759dd38c00e9a71b31b8b63f9bf67a1f2eedab86e86c4ac90df45a42a0fe9314aff01dcefb014a9a2aee47fc6d2abc0255ebb423d
resp_aes_authlen_masking_padding ef38db4dc0e8b0bba9e8967cf864975d50a1f7a17e5a6c5ab53244796e96420922ed5951491ecacf49af54c45b94b610b7884587cdf812b88200c3d88603cc1e91ce03f868c21f61835961347ea619cc6ab54d31848f8c375bbf4c4db1816182d69ef3ece718a680ea65118b2703895f16b71b9a79e475e3a94b99da179a712fef20f327d3132050cc222713e9f3703eba2dc15446bb7737e0df60149dc88909514eb6f243bdd69fe2654eb2dd7e672097a6988f54b626d0a748cd7379c03bf8e9798355b4923ab7ff94bf9ccb07377adc7075907e4117be6ee9b8e1a818b86534412154a1e648c698f4f176911f0e36f07317977931f7ab3c2289f109942ed5971b2fb8c8c7ddfd7c7d1d761719dc51e4a11b3a1bd988fcc6789333f1cb08db2e95d70936d92a947da8108468337f57ce2e7f55cec883a7c27cb950e1ea32780d56df9b65148cc818e68123d4ddcb65da2db16325a817287be986a3904d127ff418d429dd0d54952cbb9362678ebda90cdbdfcf8e60b2119558942b5bbbcd169f618c30135a4b2a7310da8338552e43181508d8c352bfd11d63213d536c1e3fc4b895cca16c75145661fe11ced66be7c97963f8e1621f07500b55aa98c45e51ac
resp_chacha_masking_padding 93ceb8abc91c69fc728ca98f8b2365f67cdb15813e229c49c553c053979fea268b1e2f287647f992c7ebe027b016630818543fada883e18d758cac912b62c883b3a0c2a20c9041b78b096f422da6765766d5e295ef9c066904af2031a3f489b4690ddf61366fe3be7c0cf0e1b40874a608b4b4197aedba6aa5679160e2cdd84d5f17a6
";

fn request_key() -> [u8; 16] {
    let mut key = [0u8; 16];
    for (index, slot) in key.iter_mut().enumerate() {
        *slot = 0x20 + index as u8;
    }
    key
}

fn request_iv() -> [u8; 16] {
    let mut iv = [0u8; 16];
    for (index, slot) in iv.iter_mut().enumerate() {
        *slot = index as u8;
    }
    iv
}

fn seq(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u8).wrapping_mul(37).wrapping_add(11))
        .collect()
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn option(mask: bool, pad: bool, auth_len: bool) -> RequestOption {
    let mut bits = RequestOption::CHUNK_STREAM.bits();
    if mask {
        bits |= RequestOption::CHUNK_MASKING.bits();
    }
    if pad {
        bits |= RequestOption::GLOBAL_PADDING.bits();
    }
    if auth_len {
        bits |= RequestOption::AUTHENTICATED_LENGTH.bits();
    }
    RequestOption::from_bits(bits)
}

fn decode_body_wire(
    security: SecurityType,
    option: RequestOption,
    keys: &VmessBodyKeys,
    wire: &[u8],
) -> (Vec<u8>, usize) {
    let mut reader = VmessBodyReader::new(security, option, keys).unwrap();
    let mut offset = 0usize;
    let mut output = Vec::new();
    let mut chunks = 0usize;
    loop {
        let size_len = reader.size_len();
        let info = reader.decode_size(&wire[offset..]).unwrap();
        offset += size_len;
        if info.is_final {
            assert_eq!(offset + info.wire_payload_len, wire.len());
            break;
        }
        let ciphertext_len = info.ciphertext_len();
        let ciphertext = &wire[offset..offset + ciphertext_len];
        let plain = reader.open_payload(ciphertext).unwrap();
        output.extend_from_slice(&plain);
        offset += info.wire_payload_len;
        chunks += 1;
        assert!(chunks < 10_000);
    }
    (output, chunks)
}

fn encode_body_wire(
    security: SecurityType,
    option: RequestOption,
    keys: &VmessBodyKeys,
    payload: &[u8],
    fill: &mut dyn FnMut(&mut [u8]),
) -> Vec<u8> {
    let mut writer = VmessBodyWriter::new(security, option, keys).unwrap();
    let max_payload = writer.max_payload_len();
    assert!(max_payload > 0);
    let mut wire = Vec::new();
    for chunk in payload.chunks(max_payload) {
        writer.write_chunk_with(chunk, &mut wire, fill).unwrap();
    }
    writer.write_final_chunk_with(&mut wire, fill).unwrap();
    wire
}

struct DeterministicPadding {
    next: u8,
}

impl DeterministicPadding {
    fn new() -> Self {
        Self { next: 0x5a }
    }

    fn fill(&mut self, buffer: &mut [u8]) {
        for byte in buffer {
            *byte = self.next;
            self.next = self.next.wrapping_add(17);
        }
    }
}

fn vector_payload(name: &str) -> Vec<u8> {
    match name {
        "req_aes_plain" | "req_chacha_plain" => b"hello vmess body".to_vec(),
        "req_aes_masking" => seq(8200),
        "req_aes_masking_padding" => b"padded body payload".to_vec(),
        "req_aes_authlen_plain" => b"auth len plain".to_vec(),
        "req_aes_authlen_masking_padding" => seq(300),
        "req_chacha_masking_padding" => b"chacha padded".to_vec(),
        "req_chacha_authlen_masking_padding" => seq(300),
        "resp_aes_masking_padding" => b"response payload".to_vec(),
        "resp_aes_authlen_masking_padding" => seq(300),
        "resp_chacha_masking_padding" => b"response chacha".to_vec(),
        other => panic!("unknown vector {other}"),
    }
}

fn vector_setup(name: &str) -> (SecurityType, RequestOption, VmessBodyKeys) {
    let security = if name.contains("chacha") {
        SecurityType::ChaCha20Poly1305
    } else {
        SecurityType::Aes128Gcm
    };
    let mask = name.contains("masking");
    let pad = name.contains("padding") && !name.contains("authlen_plain");
    let auth_len = name.contains("authlen");
    let option = option(mask, pad, auth_len);
    let keys = if name.starts_with("resp_") {
        VmessBodyKeys::response(request_key(), request_iv())
    } else {
        VmessBodyKeys::request(request_key(), request_iv())
    };
    (security, option, keys)
}

#[test]
fn go_body_vectors_decode_and_deterministic_vectors_match() {
    let mut count = 0usize;
    for line in GO_BODY_VECTORS
        .lines()
        .filter(|line| !line.trim().is_empty())
    {
        let (name, hex) = line.split_once(' ').unwrap();
        let wire = hex_bytes(hex);
        let (security, option, keys) = vector_setup(name);
        let expected = vector_payload(name);
        let (decoded, chunks) = decode_body_wire(security, option, &keys, &wire);
        assert_eq!(decoded, expected, "decode {name}");
        if name == "req_aes_masking" {
            assert_eq!(chunks, 2, "8200 bytes should use two chunks");
        }
        if matches!(
            name,
            "req_aes_plain" | "req_chacha_plain" | "req_aes_masking" | "req_aes_authlen_plain"
        ) {
            let mut padding = DeterministicPadding::new();
            let encoded = encode_body_wire(security, option, &keys, &expected, &mut |buf| {
                padding.fill(buf)
            });
            assert_eq!(encoded, wire, "deterministic encode {name}");
        }
        count += 1;
    }
    assert_eq!(count, 11);
}

#[test]
fn body_roundtrip_all_modes_and_sizes() {
    let keys = [
        VmessBodyKeys::request(request_key(), request_iv()),
        VmessBodyKeys::response(request_key(), request_iv()),
    ];
    let options = [
        option(false, false, false),
        option(true, false, false),
        option(true, true, false),
        option(false, false, true),
        option(true, false, true),
        option(true, true, true),
    ];
    let sizes = [0usize, 1, 7, 16, 300, 8110, 9000, 30_000];
    for security in [SecurityType::Aes128Gcm, SecurityType::ChaCha20Poly1305] {
        for (index, &opt) in options.iter().enumerate() {
            let direction_keys = keys[index % 2];
            for &size in &sizes {
                let payload = seq(size);
                let mut padding = DeterministicPadding::new();
                let wire = encode_body_wire(security, opt, &direction_keys, &payload, &mut |buf| {
                    padding.fill(buf)
                });
                let (decoded, chunks) = decode_body_wire(security, opt, &direction_keys, &wire);
                assert_eq!(decoded, payload, "{security:?} {opt:?} size {size}");
                let writer = VmessBodyWriter::new(security, opt, &direction_keys).unwrap();
                let expected_chunks = if size == 0 {
                    0
                } else {
                    size.div_ceil(writer.max_payload_len())
                };
                assert_eq!(chunks, expected_chunks);
                assert!(wire.len() >= size);
            }
        }
    }
}

#[test]
fn body_corruption_truncation_and_limits() {
    let keys = VmessBodyKeys::request(request_key(), request_iv());
    let security = SecurityType::Aes128Gcm;

    // Plain chunk payload authentication failure.
    let plain = option(false, false, false);
    let payload = b"corruption payload";
    let mut padding = DeterministicPadding::new();
    let mut wire = encode_body_wire(security, plain, &keys, payload, &mut |buf| {
        padding.fill(buf)
    });
    wire[2] ^= 0x01;
    let mut reader = VmessBodyReader::new(security, plain, &keys).unwrap();
    let info = reader.decode_size(&wire).unwrap();
    assert!(!info.is_final);
    assert!(matches!(
        reader.open_payload(&wire[2..2 + info.ciphertext_len()]),
        Err(VmessError::Aead(_))
    ));
    assert!(matches!(
        reader.open_payload(&[0u8; AEAD_TAG_LEN - 1]),
        Err(VmessError::InvalidChunk(_))
    ));

    // Truncated size bytes.
    let mut reader = VmessBodyReader::new(security, plain, &keys).unwrap();
    assert_eq!(reader.decode_size(&[]), Err(VmessError::Truncated));
    assert_eq!(reader.decode_size(&[0]), Err(VmessError::Truncated));

    // Oversized plain and SHAKE-masked sizes.
    let mut reader = VmessBodyReader::new(security, plain, &keys).unwrap();
    assert!(matches!(
        reader.decode_size(&[0xff, 0xff]),
        Err(VmessError::ChunkTooLarge(_))
    ));
    let masked = option(true, false, false);
    let mut mask_encoder = ShakeSizeParser::new(&request_iv());
    let mut size_wire = Vec::new();
    mask_encoder.encode(0xffff, &mut size_wire);
    let mut reader = VmessBodyReader::new(security, masked, &keys).unwrap();
    assert!(matches!(
        reader.decode_size(&size_wire),
        Err(VmessError::ChunkTooLarge(_))
    ));

    // Size smaller than tag + padding and exact final-size detection.
    let mut reader = VmessBodyReader::new(security, plain, &keys).unwrap();
    assert_eq!(
        reader.decode_size(&5u16.to_be_bytes()),
        Err(VmessError::InvalidChunkSize(5))
    );
    assert_eq!(
        reader.decode_size(&15u16.to_be_bytes()),
        Err(VmessError::InvalidChunkSize(15))
    );
    let mut reader = VmessBodyReader::new(security, plain, &keys).unwrap();
    let info = reader.decode_size(&16u16.to_be_bytes()).unwrap();
    assert!(info.is_final);
    assert_eq!(info.wire_payload_len, 16);
    assert!(reader.is_done());
    assert!(matches!(
        reader.decode_size(&[0, 0]),
        Err(VmessError::InvalidChunk(_))
    ));

    // Global padding underflow: padding is consumed from SHAKE before size.
    let masked_padding = option(true, true, false);
    let mut encoder = ShakeSizeParser::new(&request_iv());
    let padding_len = encoder.next_padding_len();
    assert!(padding_len > 0);
    let mut size_wire = Vec::new();
    encoder.encode(0, &mut size_wire);
    let mut reader = VmessBodyReader::new(security, masked_padding, &keys).unwrap();
    assert_eq!(
        reader.decode_size(&size_wire),
        Err(VmessError::InvalidChunkSize(0))
    );

    // Cleartext padding bytes are not authenticated: corrupting them does not
    // affect decoding.
    let payload = b"padding bytes ignored";
    let mut padding = DeterministicPadding::new();
    let mut wire = encode_body_wire(security, masked_padding, &keys, payload, &mut |buf| {
        padding.fill(buf)
    });
    let mut probe = VmessBodyReader::new(security, masked_padding, &keys).unwrap();
    let info = probe.decode_size(&wire).unwrap();
    assert_eq!(info.padding_len, usize::from(padding_len));
    let padding_offset = 2 + info.ciphertext_len();
    wire[padding_offset] ^= 0xff;
    let (decoded, chunks) = decode_body_wire(security, masked_padding, &keys, &wire);
    assert_eq!(decoded, payload);
    assert_eq!(chunks, 1);

    // Authenticated length corruption and truncation.
    let auth_len = option(false, false, true);
    let mut padding = DeterministicPadding::new();
    let mut wire = encode_body_wire(security, auth_len, &keys, payload, &mut |buf| {
        padding.fill(buf)
    });
    let mut reader = VmessBodyReader::new(security, auth_len, &keys).unwrap();
    assert_eq!(reader.decode_size(&wire[..17]), Err(VmessError::Truncated));
    let mut corrupted = wire.clone();
    corrupted[3] ^= 0x80;
    let mut reader = VmessBodyReader::new(security, auth_len, &keys).unwrap();
    assert!(matches!(
        reader.decode_size(&corrupted),
        Err(VmessError::Aead(_))
    ));
    // Also verify error poison/state semantics: after a failed open the stream
    // aborts; a fresh reader decodes the intact wire.
    wire[22] ^= 0x01;
    let mut reader = VmessBodyReader::new(security, auth_len, &keys).unwrap();
    let info = reader.decode_size(&wire).unwrap();
    assert!(!info.is_final);
    assert!(matches!(
        reader.open_payload(&wire[18..18 + info.ciphertext_len()]),
        Err(VmessError::Aead(_))
    ));
}

#[tokio::test]
async fn async_stream_roundtrip_all_securities_and_half_close() {
    let cases = [
        (SecurityType::Aes128Gcm, option(false, false, false), 1),
        (SecurityType::Aes128Gcm, option(true, true, false), 1),
        (SecurityType::Aes128Gcm, option(true, true, true), 1),
        (SecurityType::ChaCha20Poly1305, option(true, true, false), 1),
        (SecurityType::ChaCha20Poly1305, option(true, true, true), 0),
    ];
    for (security, opt, send_final) in cases {
        for size in [0usize, 1, 37, 9000, 40_000] {
            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            let mut server =
                VmessStream::new_server(server_io, request_key(), request_iv(), security, opt)
                    .unwrap();
            let server_task = tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                let mut received = Vec::new();
                loop {
                    let read = server.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    received.extend_from_slice(&buffer[..read]);
                    server.write_all(&buffer[..read]).await.unwrap();
                }
                server.shutdown().await.unwrap();
                received
            });
            let mut client = VmessStream::new_client(
                client_io,
                request_key(),
                request_iv(),
                security,
                opt,
                send_final == 1,
            )
            .unwrap();
            let payload = seq(size);
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, payload, "{security:?} {opt:?} size {size}");
            let received = tokio::time::timeout(WAIT, server_task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, payload, "{security:?} {opt:?} size {size}");
        }
    }
}

#[tokio::test]
async fn write_half_does_not_strand_tail_without_flush() {
    let (client_io, server_io) = tokio::io::duplex(512);
    let security = SecurityType::Aes128Gcm;
    let plain = option(false, false, false);
    let payload = seq(20_000);
    let server_payload = payload.clone();
    let server = tokio::spawn(async move {
        let mut server =
            VmessStream::new_server(server_io, request_key(), request_iv(), security, plain)
                .unwrap();
        let mut received = vec![0u8; server_payload.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, server_payload);
        server.write_all(&received).await.unwrap();
        server.flush().await.unwrap();
    });
    let client = VmessStream::new_client(
        client_io,
        request_key(),
        request_iv(),
        security,
        plain,
        true,
    )
    .unwrap();
    tokio::time::timeout(WAIT, async move {
        let mut client = client;
        client.write_all(&payload).await.unwrap();
        // Deliberately no flush(): a relay waits for the response after its
        // last uplink write while both directions remain open.
        let mut response = vec![0u8; payload.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, payload);
    })
    .await
    .expect("VMess tail was stranded waiting for an explicit flush");
    server.await.unwrap();
}

async fn client_read_error(
    wire: Vec<u8>,
    security: SecurityType,
    opt: RequestOption,
) -> std::io::Error {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let writer = tokio::spawn(async move {
        let mut server_io = server_io;
        if !wire.is_empty() {
            server_io.write_all(&wire).await.unwrap();
        }
        server_io.shutdown().await.unwrap();
    });
    let mut client =
        VmessStream::new_server(client_io, request_key(), request_iv(), security, opt).unwrap();
    let mut buffer = [0u8; 64];
    let error = tokio::time::timeout(WAIT, client.read(&mut buffer))
        .await
        .unwrap()
        .unwrap_err();
    writer.await.unwrap();
    error
}

#[tokio::test]
async fn async_stream_reports_bad_frames_and_clean_eof() {
    let keys = VmessBodyKeys::request(request_key(), request_iv());
    let security = SecurityType::Aes128Gcm;
    let plain = option(false, false, false);

    let mut padding = DeterministicPadding::new();
    let mut wire = encode_body_wire(security, plain, &keys, b"valid frame", &mut |buf| {
        padding.fill(buf)
    });
    wire[2] ^= 0x01;
    let error = client_read_error(wire, security, plain).await;
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    let mut padding = DeterministicPadding::new();
    let valid = encode_body_wire(security, plain, &keys, b"truncated frame", &mut |buf| {
        padding.fill(buf)
    });
    let error = client_read_error(valid[..8].to_vec(), security, plain).await;
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);

    let error = client_read_error(vec![0xff, 0xff, 0, 0], security, plain).await;
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    let error = client_read_error(vec![0, 5], security, plain).await;
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    let auth_len = option(false, false, true);
    let mut padding = DeterministicPadding::new();
    let mut wire = encode_body_wire(security, auth_len, &keys, b"auth length", &mut |buf| {
        padding.fill(buf)
    });
    wire[0] ^= 0x01;
    let error = client_read_error(wire, security, auth_len).await;
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    // Clean TCP FIN at a chunk boundary is a normal EOF.
    let (client_io, server_io) = tokio::io::duplex(1024);
    drop(server_io);
    let mut client =
        VmessStream::new_server(client_io, request_key(), request_iv(), security, plain).unwrap();
    let mut buffer = [0u8; 8];
    assert_eq!(client.read(&mut buffer).await.unwrap(), 0);

    // A final chunk size is enough for EOF; Go does not read its empty tag.
    let (client_io, mut server_io) = tokio::io::duplex(1024);
    let mut client =
        VmessStream::new_server(client_io, request_key(), request_iv(), security, plain).unwrap();
    let writer = tokio::spawn(async move {
        server_io.write_all(&16u16.to_be_bytes()).await.unwrap();
        server_io.shutdown().await.unwrap();
    });
    assert_eq!(client.read(&mut buffer).await.unwrap(), 0);
    writer.await.unwrap();
}

#[test]
fn replay_cache_ttl_capacity_and_safety() {
    assert_eq!(AUTH_ID_REPLAY_TTL_SECS, 120);
    assert_eq!(SESSION_HISTORY_TTL_SECS, 180);
    let mut cache = ReplayCache::<[u8; 16]>::new(4);
    let key = [7u8; 16];
    assert!(cache.check_and_insert(key, 1_000, AUTH_ID_REPLAY_TTL_SECS));
    assert!(!cache.check_and_insert(key, 1_000, AUTH_ID_REPLAY_TTL_SECS));
    assert!(!cache.check_and_insert(key, 1_119, AUTH_ID_REPLAY_TTL_SECS));
    assert!(!cache.check_and_insert(key, 1_120, AUTH_ID_REPLAY_TTL_SECS));
    assert!(cache.contains(&key, 1_120));
    assert!(!cache.contains(&key, 1_121));
    assert!(cache.check_and_insert(key, 1_121, AUTH_ID_REPLAY_TTL_SECS));
    assert!(cache.contains(&key, 1_241));
    cache.prune(1_242);
    assert!(cache.is_empty());

    let mut bounded = ReplayCache::<u32>::new(2);
    assert!(bounded.check_and_insert(1, 0, 10));
    assert!(bounded.check_and_insert(2, 5, 20));
    assert!(!bounded.check_and_insert(3, 6, 30));
    assert_eq!(bounded.len(), 2);
    assert_eq!(bounded.capacity(), 2);
    assert!(bounded.contains(&1, 6));
    assert!(bounded.contains(&2, 6));
    assert!(!bounded.contains(&3, 6));
    assert!(!bounded.check_and_insert(1, 10, 30));
    assert!(!bounded.check_and_insert(3, 10, 30));
    assert!(bounded.check_and_insert(3, 11, 30));
    assert!(!bounded.check_and_insert(1, 10, 30)); // Clock stepped back.
    assert!(bounded.contains(&2, 11));

    // Pruning an expired entry frees its slot without evicting active keys,
    // and a full cache rejects new claims until an entry expires.
    let mut heap = ReplayCache::<u32>::new(3);
    assert!(heap.check_and_insert(1, 0, 10));
    assert!(heap.check_and_insert(2, 0, 30));
    assert!(heap.check_and_insert(3, 5, 20));
    assert!(!heap.check_and_insert(4, 10, 10)); // 1 expires at 10 (inclusive).
    assert!(heap.contains(&1, 10));
    assert!(heap.check_and_insert(4, 11, 10));
    assert_eq!(heap.len(), 3);
    assert!(!heap.contains(&1, 11));
    assert!(heap.contains(&2, 11));
    assert!(heap.contains(&3, 11));
    assert!(heap.contains(&4, 11));
    assert!(!heap.check_and_insert(5, 11, 10));
    // Re-inserting an expired key replaces its stale expiry window.
    assert!(heap.check_and_insert(3, 26, 5));
    assert!(heap.contains(&3, 26));
    assert!(!heap.check_and_insert(3, 31, 5));
    assert!(heap.check_and_insert(3, 32, 5));
    heap.prune(40);
    assert!(heap.is_empty());
    assert_eq!(heap.len(), 0);

    let mut zero = ReplayCache::<u32>::new(0);
    assert!(!zero.check_and_insert(1, 0, 10));
    assert!(!zero.contains(&1, 0));
    assert!(zero.is_empty());

    let session = VmessSessionId {
        user: [1u8; 16],
        key: [2u8; 16],
        nonce: [3u8; 16],
    };
    let mut sessions = ReplayCache::new(8);
    assert!(sessions.check_and_insert(session, 10, SESSION_HISTORY_TTL_SECS));
    assert!(!sessions.check_and_insert(session, 189, SESSION_HISTORY_TTL_SECS));
    assert!(sessions.check_and_insert(session, 191, SESSION_HISTORY_TTL_SECS));
}

#[test]
fn security_resolution_option_limits_and_errors() {
    let expected_auto = if has_aes_gcm_hardware_support() {
        SecurityType::Aes128Gcm
    } else {
        SecurityType::ChaCha20Poly1305
    };
    assert_eq!(SecurityType::Auto.resolve().unwrap(), expected_auto);
    assert_eq!(
        SecurityType::Aes128Gcm.resolve().unwrap(),
        SecurityType::Aes128Gcm
    );
    assert_eq!(
        SecurityType::ChaCha20Poly1305.resolve().unwrap(),
        SecurityType::ChaCha20Poly1305
    );
    assert_eq!(
        SecurityType::Unknown.resolve(),
        Err(VmessError::UnsupportedSecurity(0))
    );
    assert!(!SecurityType::Auto.is_supported());
    assert_eq!(
        SecurityType::try_from(1),
        Err(VmessError::UnknownSecurityType(1))
    );
    assert_eq!(
        SecurityType::try_from(5),
        Err(VmessError::UnknownSecurityType(5))
    );

    let keys = VmessBodyKeys::request(request_key(), request_iv());
    let bad_padding = RequestOption::from_bits(RequestOption::GLOBAL_PADDING.bits());
    assert_eq!(
        VmessBodyWriter::new(SecurityType::Aes128Gcm, bad_padding, &keys)
            .err()
            .unwrap(),
        VmessError::InvalidOption("global padding requires chunk masking")
    );
    assert_eq!(
        VmessBodyReader::new(SecurityType::Aes128Gcm, bad_padding, &keys)
            .err()
            .unwrap(),
        VmessError::InvalidOption("global padding requires chunk masking")
    );
    for security in [SecurityType::Unknown, SecurityType::Auto] {
        assert!(matches!(
            VmessBodyWriter::new(security, option(false, false, false), &keys),
            Err(VmessError::UnsupportedSecurity(_))
        ));
    }

    let plain =
        VmessBodyWriter::new(SecurityType::Aes128Gcm, option(false, false, false), &keys).unwrap();
    assert_eq!(plain.size_len(), 2);
    assert_eq!(plain.max_payload_len(), MAX_CHUNK_SIZE - AEAD_TAG_LEN - 2);
    let masked_padding =
        VmessBodyWriter::new(SecurityType::Aes128Gcm, option(true, true, false), &keys).unwrap();
    assert_eq!(masked_padding.size_len(), 2);
    assert_eq!(
        masked_padding.max_payload_len(),
        MAX_CHUNK_SIZE - AEAD_TAG_LEN - 2 - 64
    );
    let auth_len =
        VmessBodyWriter::new(SecurityType::Aes128Gcm, option(true, true, true), &keys).unwrap();
    assert_eq!(auth_len.size_len(), 18);
    assert_eq!(
        auth_len.max_payload_len(),
        MAX_CHUNK_SIZE - AEAD_TAG_LEN - 18 - 64
    );
    let response_keys = VmessBodyKeys::response(request_key(), request_iv());
    assert_ne!(response_keys.payload_key(), keys.payload_key());
    assert_ne!(response_keys.payload_iv(), keys.payload_iv());
    assert_eq!(response_keys.auth_len_key(), keys.payload_key());
    assert_eq!(response_keys.auth_len_iv(), keys.payload_iv());
}

#[test]
fn nonce_sequence_and_writer_state_errors() {
    let keys = VmessBodyKeys::request(request_key(), request_iv());
    let plain = option(false, false, false);
    let security = SecurityType::Aes128Gcm;
    let mut writer = VmessBodyWriter::new(security, plain, &keys).unwrap();
    let mut wire = Vec::new();
    writer.write_chunk(b"same plaintext", &mut wire).unwrap();
    let first_end = wire.len();
    writer.write_chunk(b"same plaintext", &mut wire).unwrap();
    let body_len = b"same plaintext".len() + AEAD_TAG_LEN;
    assert_ne!(
        &wire[2..2 + body_len],
        &wire[first_end + 2..first_end + 2 + body_len]
    );
    writer.write_final_chunk(&mut wire).unwrap();
    assert!(writer.is_finished());
    let mut extra = Vec::new();
    assert!(matches!(
        writer.write_chunk(b"x", &mut extra),
        Err(VmessError::InvalidChunk(_))
    ));
    assert!(extra.is_empty());

    let mut reader = VmessBodyReader::new(security, plain, &keys).unwrap();
    let mut offset = 0usize;
    for _ in 0..2 {
        let info = reader.decode_size(&wire[offset..]).unwrap();
        assert!(!info.is_final);
        offset += 2;
        let plain_chunk = reader
            .open_payload(&wire[offset..offset + info.ciphertext_len()])
            .unwrap();
        assert_eq!(plain_chunk, b"same plaintext");
        offset += info.wire_payload_len;
    }
    let info = reader.decode_size(&wire[offset..]).unwrap();
    assert!(info.is_final);
}
